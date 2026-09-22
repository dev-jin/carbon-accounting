"""A stand-in language model with a verifiable identity.

The model produces deterministic pseudo-text so that the surrounding machinery
(metering, attestation, receipts) can be exercised end to end without weights.
"""

import hashlib

from pydantic import BaseModel

from carbonreceipt.crypto import canonical_json, sha256_hex

_VOCABULARY = (
    "the", "model", "reads", "each", "token", "and", "predicts", "what", "follows",
    "while", "the", "meter", "counts", "energy", "for", "prefill", "and", "decode",
    "so", "every", "response", "carries", "a", "receipt", "an", "auditor", "can",
    "check", "against", "the", "log", "without", "trusting", "the", "provider",
)  # fmt: skip


class ModelManifest(BaseModel):
    """Signed-manifest style identity: the measurement is a hash over this document."""

    name: str
    version: str
    weights_hash: str

    def measurement(self) -> str:
        return sha256_hex(canonical_json(self.model_dump(mode="json")))


class StubModel:
    def __init__(self, name: str, version: str = "1", weights_seed: int = 0) -> None:
        self._weights = hashlib.shake_256(f"{name}:{version}:{weights_seed}".encode()).digest(
            64 * 1024
        )
        self.manifest = ModelManifest(
            name=name, version=version, weights_hash=sha256_hex(self._weights)
        )
        self.name = name
        self.measurement = self.manifest.measurement()

    @staticmethod
    def tokenize(text: str) -> list[str]:
        return text.split()

    def generate(self, prompt: str, max_tokens: int) -> list[str]:
        """Return output tokens; the length and content depend only on weights and prompt."""
        seed = hashlib.sha256(self._weights[:32] + prompt.encode()).digest()
        length = min(max_tokens, 8 + seed[0] % 24)
        tokens: list[str] = []
        state = int.from_bytes(seed[1:9], "big")
        for _ in range(length):
            state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
            tokens.append(_VOCABULARY[(state >> 33) % len(_VOCABULARY)])
        return tokens
