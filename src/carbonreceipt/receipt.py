"""The carbon receipt: a signed, privacy-preserving record of one inference request."""

from datetime import datetime

from pydantic import BaseModel

from carbonreceipt.attestation import Attestation
from carbonreceipt.crypto import SignedModel, canonical_json, sha256
from carbonreceipt.energy import EnergyAttribution
from carbonreceipt.grid import CarbonIntensity

RECEIPT_VERSION = 1


class ModelIdentity(BaseModel):
    name: str
    measurement: str


class CarbonEmission(BaseModel):
    grams: float
    intensity: CarbonIntensity


class CarbonReceipt(SignedModel):
    """Binds metered energy, emissions, model identity and request hash under one signature.

    Request and response appear only as hashes, so a receipt can be handed to an
    auditor without disclosing customer data.
    """

    version: int = RECEIPT_VERSION
    issued_at: datetime
    region: str
    request_hash: str
    response_hash: str
    model: ModelIdentity
    energy: EnergyAttribution
    carbon: CarbonEmission
    attestation: Attestation

    def digest(self) -> bytes:
        """The value appended to the transparency log; covers the signature too."""
        return sha256(canonical_json(self.model_dump(mode="json")))
