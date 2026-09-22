"""Carbon-aware routing driven by verified receipts rather than provider estimates."""

from collections.abc import Iterable
from dataclasses import dataclass

from carbonreceipt.receipt import CarbonReceipt
from carbonreceipt.verifier import LogEntry, Verifier


@dataclass
class CandidateStats:
    samples: int = 0
    grams_per_token: float = 0.0
    grams_per_request: float = 0.0


class CarbonAwareRouter:
    """Keeps exponentially weighted emission stats per candidate and prefers the cleanest.

    Only receipts that pass verification update the stats, so a candidate cannot
    attract traffic by under-reporting.
    """

    def __init__(self, verifier: Verifier, candidates: Iterable[str], alpha: float = 0.2) -> None:
        self._verifier = verifier
        self._alpha = alpha
        self._stats = {name: CandidateStats() for name in candidates}

    @property
    def candidates(self) -> list[str]:
        return list(self._stats)

    def stats(self, candidate: str) -> CandidateStats:
        return self._stats[candidate]

    def record(
        self, candidate: str, receipt: CarbonReceipt, log_entry: LogEntry | None = None
    ) -> None:
        """Fold a receipt into a candidate's stats; raises if the receipt does not verify."""
        self._verifier.verify(receipt, log_entry)
        stats = self._stats[candidate]
        tokens = receipt.energy.prefill_tokens + receipt.energy.decode_tokens
        per_token = receipt.carbon.grams / tokens if tokens else 0.0
        if stats.samples == 0:
            stats.grams_per_token = per_token
            stats.grams_per_request = receipt.carbon.grams
        else:
            stats.grams_per_token += self._alpha * (per_token - stats.grams_per_token)
            stats.grams_per_request += self._alpha * (
                receipt.carbon.grams - stats.grams_per_request
            )
        stats.samples += 1

    def choose(self, exclude: Iterable[str] = ()) -> str:
        """Pick the candidate with the lowest verified per-token emissions.

        Candidates with no verified receipts yet are tried first, so that every
        option is measured before the router settles on one.
        """
        excluded = set(exclude)
        eligible = [(n, s) for n, s in self._stats.items() if n not in excluded]
        if not eligible:
            raise ValueError("no eligible candidates")
        unmeasured = [n for n, s in eligible if s.samples == 0]
        if unmeasured:
            return unmeasured[0]
        return min(eligible, key=lambda item: item[1].grams_per_token)[0]

    def ranking(self) -> list[tuple[str, CandidateStats]]:
        return sorted(self._stats.items(), key=lambda item: item[1].grams_per_token)
