"""Hashing, canonical encoding and Ed25519 signing shared across the project."""

import hashlib
import json
from typing import Any, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> bytes:
    """Encode a JSON-compatible value deterministically so it can be hashed and signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class VerifyKey:
    """An Ed25519 public key, exchanged on the wire as raw hex."""

    def __init__(self, key: Ed25519PublicKey) -> None:
        self._key = key

    @classmethod
    def from_hex(cls, value: str) -> Self:
        return cls(Ed25519PublicKey.from_public_bytes(bytes.fromhex(value)))

    def hex(self) -> str:
        raw = self._key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return raw.hex()

    def verify(self, signature: bytes, message: bytes) -> bool:
        try:
            self._key.verify(signature, message)
        except InvalidSignature:
            return False
        return True

    def __eq__(self, other: object) -> bool:
        return isinstance(other, VerifyKey) and self.hex() == other.hex()

    def __hash__(self) -> int:
        return hash(self.hex())

    def __repr__(self) -> str:
        return f"VerifyKey({self.hex()[:8]}…)"


class SigningKey:
    """An Ed25519 private key. Never serialised; it lives where it was generated."""

    def __init__(self, key: Ed25519PrivateKey | None = None) -> None:
        self._key = key or Ed25519PrivateKey.generate()
        self.public = VerifyKey(self._key.public_key())

    @classmethod
    def generate(cls) -> Self:
        return cls()

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


class SignedModel(BaseModel):
    """A wire object carrying a detached signature over its canonical encoding.

    The signature covers every field except ``signature`` itself. Nested signed
    objects keep their own signatures, so an outer signature also commits to them.
    """

    signature: str = ""

    def signing_bytes(self) -> bytes:
        return canonical_json(self.model_dump(mode="json", exclude={"signature"}))

    def signed_by(self, key: SigningKey) -> Self:
        return self.model_copy(update={"signature": key.sign(self.signing_bytes()).hex()})

    def verify_signature(self, key: VerifyKey) -> bool:
        if not self.signature:
            return False
        try:
            signature = bytes.fromhex(self.signature)
        except ValueError:
            return False
        return key.verify(signature, self.signing_bytes())
