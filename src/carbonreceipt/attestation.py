"""Attestation chain: manufacturer root of trust -> device identity -> enclave quote."""

from collections.abc import Mapping
from datetime import UTC, datetime

from pydantic import BaseModel

from carbonreceipt.crypto import SignedModel, SigningKey, VerifyKey


class AttestationError(Exception):
    """The attestation chain does not lead to a trusted hardware root."""


class DeviceCertificate(SignedModel):
    """Binds a device identity key to a device, signed by the manufacturer's root."""

    device_id: str
    public_key: str
    issuer: str


class Quote(SignedModel):
    """Attested state produced inside the enclave and signed with the device key.

    Beyond firmware and model measurements, the quote certifies the public half
    of the receipt signing key that was generated inside the enclave.
    """

    device_id: str
    firmware_measurement: str
    model_name: str
    model_measurement: str
    signing_key: str
    issued_at: datetime


class Attestation(BaseModel):
    quote: Quote
    device_certificate: DeviceCertificate


class RootOfTrust:
    """The accelerator manufacturer's certificate authority."""

    def __init__(self, name: str, key: SigningKey | None = None) -> None:
        self.name = name
        self._key = key or SigningKey.generate()
        self.verify_key = self._key.public

    def certify(self, device_id: str, public_key: VerifyKey) -> DeviceCertificate:
        certificate = DeviceCertificate(
            device_id=device_id, public_key=public_key.hex(), issuer=self.name
        )
        return certificate.signed_by(self._key)


def now_utc() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def verify_attestation(
    attestation: Attestation, trusted_roots: Mapping[str, VerifyKey]
) -> VerifyKey:
    """Walk the chain from the hardware root to the quote and return the certified signing key."""
    certificate = attestation.device_certificate
    root_key = trusted_roots.get(certificate.issuer)
    if root_key is None:
        raise AttestationError(f"unknown hardware root {certificate.issuer!r}")
    if not certificate.verify_signature(root_key):
        raise AttestationError("device certificate signature is invalid")

    try:
        device_key = VerifyKey.from_hex(certificate.public_key)
    except ValueError as exc:
        raise AttestationError("device certificate carries a malformed key") from exc

    quote = attestation.quote
    if quote.device_id != certificate.device_id:
        raise AttestationError("quote and device certificate disagree on device identity")
    if not quote.verify_signature(device_key):
        raise AttestationError("quote signature is invalid")
    try:
        return VerifyKey.from_hex(quote.signing_key)
    except ValueError as exc:
        raise AttestationError("quote carries a malformed signing key") from exc
