"""Energy attribution: metering phases, apportioning batches and converting to CO2."""

from collections.abc import Sequence
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel

JOULES_PER_KWH = 3_600_000.0


class Phase(StrEnum):
    PREFILL = "prefill"
    DECODE = "decode"


class EnergyMeter(Protocol):
    """A monotonically increasing energy counter, in joules, read from inside the TEE."""

    def read(self) -> float: ...


class ApportionmentRule(StrEnum):
    PROPORTIONAL_TOKENS = "proportional-tokens"
    EQUAL_SHARE = "equal-share"


def apportion(total: float, weights: Sequence[float], rule: ApportionmentRule) -> list[float]:
    """Split the energy of a batch interval among its concurrent requests."""
    if not weights:
        return []
    if rule is ApportionmentRule.EQUAL_SHARE:
        return [total / len(weights)] * len(weights)
    weight_sum = sum(weights)
    if weight_sum <= 0:
        return [total / len(weights)] * len(weights)
    return [total * w / weight_sum for w in weights]


class Apportionment(BaseModel):
    rule: ApportionmentRule
    batch_size: int
    share: float


class EnergyAttribution(BaseModel):
    """Energy attributed to one request, decomposed by phase and normalised per token.

    ``total_joules`` and ``per_token_joules`` are stored explicitly rather than
    derived so that a verifier can check the arithmetic in the receipt.
    """

    prefill_joules: float
    decode_joules: float
    prefill_tokens: int
    decode_tokens: int
    total_joules: float
    per_token_joules: float
    overhead_factor: float
    apportionment: Apportionment

    @classmethod
    def build(
        cls,
        *,
        prefill_joules: float,
        decode_joules: float,
        prefill_tokens: int,
        decode_tokens: int,
        overhead_factor: float,
        apportionment: Apportionment,
    ) -> "EnergyAttribution":
        return cls(
            prefill_joules=prefill_joules,
            decode_joules=decode_joules,
            prefill_tokens=prefill_tokens,
            decode_tokens=decode_tokens,
            total_joules=prefill_joules + decode_joules,
            per_token_joules=decode_joules / decode_tokens if decode_tokens else 0.0,
            overhead_factor=overhead_factor,
            apportionment=apportionment,
        )


def grams_co2(joules: float, grams_per_kwh: float, overhead_factor: float = 1.0) -> float:
    """Convert accelerator energy to grams of CO2e, applying a datacenter overhead (PUE)."""
    return joules * overhead_factor / JOULES_PER_KWH * grams_per_kwh
