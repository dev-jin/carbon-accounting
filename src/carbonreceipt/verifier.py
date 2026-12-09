"""Independent verification of receipts using only public trust anchors.

A verifier needs no access to the provider's telemetry: it checks the hardware
attestation chain, the receipt signature, the grid data signature, the energy
and carbon arithmetic, and inclusion in the transparency log.
"""

import math

from pydantic import BaseModel

from carbonreceipt.attestation import AttestationError, verify_attestation
from carbonreceipt.crypto import VerifyKey
from carbonreceipt.energy import grams_co2
from carbonreceipt.receipt import RECEIPT_VERSION, CarbonReceipt
from carbonreceipt.tlog import InclusionProof, TreeHead, leaf_hash, verify_inclusion


class TrustAnchors(BaseModel):
    """Public keys the verifier trusts, keyed by issuer name. Distributed out of band."""

    hardware_roots: dict[str, str]
    grid_issuers: dict[str, str]
    log_keys: dict[str, str]


class LogEntry(BaseModel):
    inclusion: InclusionProof
    tree_head: TreeHead


class VerificationError(Exception):
    def __init__(self, check: str, reason: str) -> None:
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason


class Verifier:
    CHECKS = (
        "attestation-chain",
        "model-identity",
        "receipt-signature",
        "carbon-intensity",
        "arithmetic",
        "log-inclusion",
    )

    def __init__(self, anchors: TrustAnchors, rel_tol: float = 1e-9) -> None:
        self._roots = {n: VerifyKey.from_hex(k) for n, k in anchors.hardware_roots.items()}
        self._grid = {n: VerifyKey.from_hex(k) for n, k in anchors.grid_issuers.items()}
        self._logs = {n: VerifyKey.from_hex(k) for n, k in anchors.log_keys.items()}
        self._rel_tol = rel_tol

    def verify(self, receipt: CarbonReceipt, log_entry: LogEntry | None = None) -> list[str]:
        """Return the checks that passed, or raise ``VerificationError`` on the first failure."""
        passed: list[str] = []
        if receipt.version != RECEIPT_VERSION:
            raise VerificationError("receipt-signature", f"unsupported version {receipt.version}")

        try:
            signing_key = verify_attestation(receipt.attestation, self._roots)
        except AttestationError as exc:
            raise VerificationError("attestation-chain", str(exc)) from exc
        passed.append("attestation-chain")

        quote = receipt.attestation.quote
        if (quote.model_name, quote.model_measurement) != (
            receipt.model.name,
            receipt.model.measurement,
        ):
            raise VerificationError("model-identity", "receipt model does not match attested model")
        passed.append("model-identity")

        if not receipt.verify_signature(signing_key):
            raise VerificationError("receipt-signature", "signature does not match attested key")
        passed.append("receipt-signature")

        self._check_intensity(receipt)
        passed.append("carbon-intensity")

        self._check_arithmetic(receipt)
        passed.append("arithmetic")

        if log_entry is not None:
            self._check_inclusion(receipt, log_entry)
            passed.append("log-inclusion")
        return passed

    def _check_intensity(self, receipt: CarbonReceipt) -> None:
        datum = receipt.carbon.intensity
        key = self._grid.get(datum.issuer)
        if key is None:
            raise VerificationError("carbon-intensity", f"unknown issuer {datum.issuer!r}")
        if not datum.verify_signature(key):
            raise VerificationError("carbon-intensity", "signature is invalid")
        if datum.region != receipt.region:
            raise VerificationError("carbon-intensity", "region does not match receipt")
        if not datum.covers(receipt.issued_at):
            raise VerificationError("carbon-intensity", "validity window excludes issue time")

    def _close(self, a: float, b: float) -> bool:
        return math.isclose(a, b, rel_tol=self._rel_tol, abs_tol=1e-12)

    def _check_arithmetic(self, receipt: CarbonReceipt) -> None:
        energy = receipt.energy
        close = self._close
        if not close(energy.total_joules, energy.prefill_joules + energy.decode_joules):
            raise VerificationError("arithmetic", "total energy is not the sum of phases")
        expected_per_token = (
            energy.decode_joules / energy.decode_tokens if energy.decode_tokens else 0.0
        )
        if not close(energy.per_token_joules, expected_per_token):
            raise VerificationError("arithmetic", "per-token energy is inconsistent")
        if energy.apportionment.batch_size < 1 or not 0.0 <= energy.apportionment.share <= 1.0:
            raise VerificationError("arithmetic", "apportionment is out of range")
        expected_grams = grams_co2(
            energy.total_joules,
            receipt.carbon.intensity.grams_per_kwh,
            energy.overhead_factor,
        )
        if not close(receipt.carbon.grams, expected_grams):
            raise VerificationError("arithmetic", "carbon value does not follow from energy")

    def _check_inclusion(self, receipt: CarbonReceipt, entry: LogEntry) -> None:
        head = entry.tree_head
        key = self._logs.get(head.log_id)
        if key is None:
            raise VerificationError("log-inclusion", f"unknown log {head.log_id!r}")
        if not head.verify_signature(key):
            raise VerificationError("log-inclusion", "tree head signature is invalid")
        if entry.inclusion.tree_size != head.tree_size:
            raise VerificationError("log-inclusion", "proof and tree head sizes differ")
        try:
            root_hash = bytes.fromhex(head.root_hash)
        except ValueError as exc:
            raise VerificationError("log-inclusion", "tree head root hash is malformed") from exc
        leaf = leaf_hash(receipt.digest())
        if not verify_inclusion(leaf, entry.inclusion, root_hash):
            raise VerificationError("log-inclusion", "inclusion proof does not reach the root")
