"""Aggregation of receipts into a reporting-period emissions statement."""

from collections.abc import Iterable
from datetime import datetime

from pydantic import BaseModel

from carbonreceipt.receipt import CarbonReceipt


class EmissionsSummary(BaseModel):
    receipts: int = 0
    tokens: int = 0
    joules: float = 0.0
    grams: float = 0.0

    def add(self, receipt: CarbonReceipt) -> None:
        self.receipts += 1
        self.tokens += receipt.energy.prefill_tokens + receipt.energy.decode_tokens
        self.joules += receipt.energy.total_joules
        self.grams += receipt.carbon.grams


class EmissionsReport(BaseModel):
    """A period total plus the receipt digests it was built from.

    An auditor re-verifies the underlying receipts and checks each digest against
    the transparency log; the totals then follow by arithmetic.
    """

    period_start: datetime
    period_end: datetime
    total: EmissionsSummary
    by_model: dict[str, EmissionsSummary]
    by_region: dict[str, EmissionsSummary]
    receipt_digests: list[str]


def build_report(
    receipts: Iterable[CarbonReceipt], period_start: datetime, period_end: datetime
) -> EmissionsReport:
    total = EmissionsSummary()
    by_model: dict[str, EmissionsSummary] = {}
    by_region: dict[str, EmissionsSummary] = {}
    digests: list[str] = []
    for receipt in receipts:
        if not period_start <= receipt.issued_at < period_end:
            continue
        total.add(receipt)
        by_model.setdefault(receipt.model.name, EmissionsSummary()).add(receipt)
        by_region.setdefault(receipt.region, EmissionsSummary()).add(receipt)
        digests.append(receipt.digest().hex())
    return EmissionsReport(
        period_start=period_start,
        period_end=period_end,
        total=total,
        by_model=dict(sorted(by_model.items())),
        by_region=dict(sorted(by_region.items())),
        receipt_digests=digests,
    )
