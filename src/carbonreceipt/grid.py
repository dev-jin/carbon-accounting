"""Signed grid carbon-intensity data for the regions that host inference."""

import math
from datetime import datetime, timedelta
from enum import StrEnum
from typing import ClassVar

from carbonreceipt.attestation import now_utc
from carbonreceipt.crypto import SignedModel, SigningKey


class IntensityBasis(StrEnum):
    LOCATION = "location-based"
    MARKET = "market-based"


class CarbonIntensity(SignedModel):
    """Emissions per unit of energy for one grid region over one interval, signed by its issuer."""

    region: str
    grams_per_kwh: float
    basis: IntensityBasis
    valid_from: datetime
    valid_to: datetime
    issuer: str

    def covers(self, at: datetime) -> bool:
        return self.valid_from <= at < self.valid_to


class GridIntensityService:
    """Issues signed intensity data from a small table with an hourly profile.

    Baselines are annual averages in gCO2e/kWh; the diurnal swing stands in for
    the real-time data a production service would source from the grid operator.
    """

    BASELINES: ClassVar[dict[str, float]] = {
        "ca-central-1": 130.0,
        "us-east-1": 380.0,
        "us-west-2": 290.0,
        "eu-north-1": 40.0,
        "eu-central-1": 350.0,
        "ap-southeast-1": 470.0,
    }

    def __init__(self, issuer: str = "grid-intensity-sim", key: SigningKey | None = None) -> None:
        self.issuer = issuer
        self._key = key or SigningKey.generate()
        self.verify_key = self._key.public

    def regions(self) -> list[str]:
        return sorted(self.BASELINES)

    def current(self, region: str, at: datetime | None = None) -> CarbonIntensity:
        if region not in self.BASELINES:
            raise KeyError(f"unknown grid region {region!r}")
        at = at or now_utc()
        interval_start = at.replace(minute=0, second=0, microsecond=0)
        swing = 1.0 + 0.15 * math.sin(2 * math.pi * (at.hour - 6) / 24)
        datum = CarbonIntensity(
            region=region,
            grams_per_kwh=round(self.BASELINES[region] * swing, 2),
            basis=IntensityBasis.LOCATION,
            valid_from=interval_start,
            valid_to=interval_start + timedelta(hours=1),
            issuer=self.issuer,
        )
        return datum.signed_by(self._key)
