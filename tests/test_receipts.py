from datetime import UTC, datetime, timedelta

import pytest

from carbonreceipt.enclave import Enclave, InferenceRequest
from carbonreceipt.energy import grams_co2
from carbonreceipt.grid import CarbonIntensity, GridIntensityService
from carbonreceipt.receipt import CarbonReceipt
from carbonreceipt.tlog import TransparencyLog
from carbonreceipt.verifier import LogEntry, TrustAnchors, VerificationError, Verifier


def issue(enclave: Enclave, grid: GridIntensityService, request: InferenceRequest) -> CarbonReceipt:
    [execution] = enclave.execute([request])
    return enclave.issue_receipt(execution, grid.current("ca-central-1"))


def test_receipt_content(enclave: Enclave, grid: GridIntensityService, request_: InferenceRequest):
    receipt = issue(enclave, grid, request_)
    energy = receipt.energy
    assert receipt.request_hash == request_.digest()
    assert energy.prefill_tokens == 6
    assert energy.decode_tokens > 0
    assert energy.total_joules == pytest.approx(energy.prefill_joules + energy.decode_joules)
    assert energy.per_token_joules == pytest.approx(energy.decode_joules / energy.decode_tokens)
    assert energy.apportionment.batch_size == 1
    assert energy.apportionment.share == pytest.approx(1.0)
    assert receipt.carbon.grams == pytest.approx(
        grams_co2(energy.total_joules, receipt.carbon.intensity.grams_per_kwh, 1.2)
    )
    assert receipt.model.measurement == receipt.attestation.quote.model_measurement


def test_receipt_hides_request_content(
    enclave: Enclave, grid: GridIntensityService, request_: InferenceRequest
):
    receipt = issue(enclave, grid, request_)
    assert request_.prompt not in receipt.model_dump_json()


def test_batch_energy_is_apportioned_by_tokens(enclave: Enclave) -> None:
    short = InferenceRequest(prompt="one two", max_tokens=8)
    long = InferenceRequest(prompt="one two three four five six seven eight", max_tokens=8)
    executions = enclave.execute([short, long])
    prefill = [e.energy.prefill_joules for e in executions]
    assert prefill[1] == pytest.approx(prefill[0] * 4)
    assert sum(e.energy.apportionment.share for e in executions) == pytest.approx(1.0)
    assert all(e.energy.apportionment.batch_size == 2 for e in executions)


def test_full_verification_passes(
    enclave: Enclave,
    grid: GridIntensityService,
    log: TransparencyLog,
    verifier: Verifier,
    request_: InferenceRequest,
):
    receipt = issue(enclave, grid, request_)
    index = log.append(receipt.digest())
    entry = LogEntry(inclusion=log.inclusion_proof(index), tree_head=log.head())
    assert verifier.verify(receipt, entry) == list(Verifier.CHECKS)


def test_verification_without_log_entry_skips_inclusion(
    enclave: Enclave, grid: GridIntensityService, verifier: Verifier, request_: InferenceRequest
):
    assert "log-inclusion" not in verifier.verify(issue(enclave, grid, request_))


def test_tampered_energy_breaks_signature(
    enclave: Enclave, grid: GridIntensityService, verifier: Verifier, request_: InferenceRequest
):
    receipt = issue(enclave, grid, request_)
    energy = receipt.energy.model_copy(update={"decode_joules": receipt.energy.decode_joules / 2})
    with pytest.raises(VerificationError, match="receipt-signature"):
        verifier.verify(receipt.model_copy(update={"energy": energy}))


def test_receipt_from_unattested_enclave_is_rejected(
    enclave: Enclave, grid: GridIntensityService, request_: InferenceRequest
):
    receipt = issue(enclave, grid, request_)
    verifier = Verifier(TrustAnchors(hardware_roots={}, grid_issuers={}, log_keys={}))
    with pytest.raises(VerificationError, match="attestation-chain"):
        verifier.verify(receipt)


def test_intensity_from_untrusted_issuer_is_rejected(
    enclave: Enclave, verifier: Verifier, request_: InferenceRequest
):
    rogue = GridIntensityService("rogue-grid")
    [execution] = enclave.execute([request_])
    receipt = enclave.issue_receipt(execution, rogue.current("ca-central-1"))
    with pytest.raises(VerificationError, match="unknown issuer"):
        verifier.verify(receipt)


def test_stale_intensity_is_rejected(
    enclave: Enclave, grid: GridIntensityService, verifier: Verifier, request_: InferenceRequest
):
    [execution] = enclave.execute([request_])
    stale = grid.current("ca-central-1", at=datetime.now(UTC) - timedelta(days=2))
    receipt = enclave.issue_receipt(execution, stale)
    with pytest.raises(VerificationError, match="validity window"):
        verifier.verify(receipt)


def test_bad_inclusion_proof_is_rejected(
    enclave: Enclave,
    grid: GridIntensityService,
    log: TransparencyLog,
    verifier: Verifier,
    request_: InferenceRequest,
):
    receipt = issue(enclave, grid, request_)
    log.append(b"someone else's receipt")
    entry = LogEntry(inclusion=log.inclusion_proof(0), tree_head=log.head())
    with pytest.raises(VerificationError, match="inclusion proof"):
        verifier.verify(receipt, entry)


def test_malformed_inclusion_proof_is_a_verification_failure(
    enclave: Enclave,
    grid: GridIntensityService,
    log: TransparencyLog,
    verifier: Verifier,
    request_: InferenceRequest,
):
    receipt = issue(enclave, grid, request_)
    log.append(receipt.digest())
    log.append(b"another receipt")
    proof = log.inclusion_proof(0).model_copy(update={"path": ["zz"]})
    entry = LogEntry(inclusion=proof, tree_head=log.head())
    with pytest.raises(VerificationError, match="inclusion proof"):
        verifier.verify(receipt, entry)


def test_intensity_signature_covers_all_fields(grid: GridIntensityService) -> None:
    datum = grid.current("eu-north-1")
    assert isinstance(datum, CarbonIntensity)
    assert datum.verify_signature(grid.verify_key)
    assert not datum.model_copy(update={"grams_per_kwh": 1.0}).verify_signature(grid.verify_key)
