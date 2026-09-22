import random

import pytest

from carbonreceipt.accelerator import SimulatedAccelerator
from carbonreceipt.attestation import RootOfTrust
from carbonreceipt.enclave import Enclave, InferenceRequest
from carbonreceipt.grid import GridIntensityService
from carbonreceipt.model import StubModel
from carbonreceipt.server import InferenceService, Settings
from carbonreceipt.tlog import TransparencyLog
from carbonreceipt.verifier import TrustAnchors, Verifier


@pytest.fixture
def root() -> RootOfTrust:
    return RootOfTrust("test-silicon")


@pytest.fixture
def accelerator(root: RootOfTrust) -> SimulatedAccelerator:
    return SimulatedAccelerator("gpu-0", root, rng=random.Random(7))


@pytest.fixture
def model() -> StubModel:
    return StubModel("test-model")


@pytest.fixture
def enclave(accelerator: SimulatedAccelerator, model: StubModel) -> Enclave:
    return Enclave(accelerator, model, overhead_factor=1.2)


@pytest.fixture
def grid() -> GridIntensityService:
    return GridIntensityService("test-grid")


@pytest.fixture
def log() -> TransparencyLog:
    return TransparencyLog("test-log")


@pytest.fixture
def anchors(root: RootOfTrust, grid: GridIntensityService, log: TransparencyLog) -> TrustAnchors:
    return TrustAnchors(
        hardware_roots={root.name: root.verify_key.hex()},
        grid_issuers={grid.issuer: grid.verify_key.hex()},
        log_keys={log.log_id: log.verify_key.hex()},
    )


@pytest.fixture
def verifier(anchors: TrustAnchors) -> Verifier:
    return Verifier(anchors)


@pytest.fixture
def request_() -> InferenceRequest:
    return InferenceRequest(prompt="how much energy did this take", max_tokens=32)


@pytest.fixture
def service() -> InferenceService:
    return InferenceService(Settings(batch_window_ms=1))
