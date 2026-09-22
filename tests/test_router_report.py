import random
from datetime import UTC, datetime, timedelta

import pytest

from carbonreceipt.accelerator import SimulatedAccelerator
from carbonreceipt.attestation import RootOfTrust
from carbonreceipt.enclave import Enclave, InferenceRequest
from carbonreceipt.grid import GridIntensityService
from carbonreceipt.model import StubModel
from carbonreceipt.receipt import CarbonReceipt
from carbonreceipt.report import build_report
from carbonreceipt.router import CarbonAwareRouter
from carbonreceipt.verifier import VerificationError, Verifier


def receipt_in(
    region: str, root: RootOfTrust, grid: GridIntensityService, name: str
) -> CarbonReceipt:
    accelerator = SimulatedAccelerator(f"gpu-{region}", root, rng=random.Random(1))
    enclave = Enclave(accelerator, StubModel(name))
    [execution] = enclave.execute([InferenceRequest(prompt="route me somewhere clean")])
    return enclave.issue_receipt(execution, grid.current(region))


def test_router_explores_then_prefers_lowest_carbon(
    root: RootOfTrust, grid: GridIntensityService, verifier: Verifier
) -> None:
    regions = ["ap-southeast-1", "eu-north-1", "us-east-1"]
    router = CarbonAwareRouter(verifier, regions)
    seen = []
    for _ in regions:
        choice = router.choose()
        seen.append(choice)
        router.record(choice, receipt_in(choice, root, grid, "m"))
    assert sorted(seen) == regions
    assert router.choose() == "eu-north-1"
    assert router.choose(exclude=["eu-north-1"]) == "us-east-1"
    assert [name for name, _ in router.ranking()] == ["eu-north-1", "us-east-1", "ap-southeast-1"]


def test_router_rejects_unverifiable_receipts(
    root: RootOfTrust, grid: GridIntensityService, verifier: Verifier
) -> None:
    router = CarbonAwareRouter(verifier, ["us-east-1"])
    receipt = receipt_in("us-east-1", root, grid, "m")
    forged = receipt.model_copy(update={"carbon": receipt.carbon.model_copy(update={"grams": 0.0})})
    with pytest.raises(VerificationError, match="receipt-signature"):
        router.record("us-east-1", forged)
    assert router.stats("us-east-1").samples == 0


def test_router_with_nothing_eligible(verifier: Verifier) -> None:
    router = CarbonAwareRouter(verifier, ["a"])
    with pytest.raises(ValueError):
        router.choose(exclude=["a"])


def test_report_aggregates_and_filters_by_period(
    root: RootOfTrust, grid: GridIntensityService
) -> None:
    receipts = [
        receipt_in("us-east-1", root, grid, "alpha"),
        receipt_in("us-east-1", root, grid, "beta"),
        receipt_in("eu-north-1", root, grid, "alpha"),
    ]
    now = datetime.now(UTC)
    report = build_report(receipts, now - timedelta(hours=1), now + timedelta(hours=1))
    assert report.total.receipts == 3
    assert report.total.grams == pytest.approx(sum(r.carbon.grams for r in receipts))
    assert report.by_model["alpha"].receipts == 2
    assert report.by_region["eu-north-1"].receipts == 1
    assert report.receipt_digests == [r.digest().hex() for r in receipts]

    empty = build_report(receipts, now - timedelta(days=2), now - timedelta(days=1))
    assert empty.total.receipts == 0
    assert empty.receipt_digests == []
