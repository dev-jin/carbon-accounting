import pytest

from carbonreceipt.attestation import AttestationError, RootOfTrust, verify_attestation
from carbonreceipt.enclave import Enclave


def test_chain_verifies_and_yields_signing_key(enclave: Enclave, root: RootOfTrust) -> None:
    key = verify_attestation(enclave.attestation, {root.name: root.verify_key})
    assert key.hex() == enclave.attestation.quote.signing_key


def test_unknown_root_is_rejected(enclave: Enclave) -> None:
    other = RootOfTrust("someone-else")
    with pytest.raises(AttestationError, match="unknown hardware root"):
        verify_attestation(enclave.attestation, {other.name: other.verify_key})


def test_forged_root_key_is_rejected(enclave: Enclave, root: RootOfTrust) -> None:
    other = RootOfTrust(root.name)
    with pytest.raises(AttestationError, match="device certificate"):
        verify_attestation(enclave.attestation, {root.name: other.verify_key})


def test_tampered_quote_is_rejected(enclave: Enclave, root: RootOfTrust) -> None:
    quote = enclave.attestation.quote.model_copy(update={"model_measurement": "00" * 32})
    tampered = enclave.attestation.model_copy(update={"quote": quote})
    with pytest.raises(AttestationError, match="quote signature"):
        verify_attestation(tampered, {root.name: root.verify_key})
