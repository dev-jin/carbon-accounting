"""Inference API that returns a carbon receipt in-band with every response."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel

from carbonreceipt.accelerator import SimulatedAccelerator
from carbonreceipt.attestation import Attestation, RootOfTrust
from carbonreceipt.enclave import Enclave, InferenceRequest
from carbonreceipt.grid import GridIntensityService
from carbonreceipt.model import StubModel
from carbonreceipt.receipt import CarbonReceipt
from carbonreceipt.tlog import ConsistencyProof, InclusionProof, TransparencyLog, TreeHead
from carbonreceipt.verifier import LogEntry, TrustAnchors


class Settings(BaseModel):
    region: str = "ca-central-1"
    model_name: str = "stub-7b"
    device_id: str = "sim-gpu-0"
    manufacturer: str = "sim-silicon"
    log_id: str = "carbon-log-1"
    overhead_factor: float = 1.2
    max_batch: int = 8
    batch_window_ms: float = 5.0


class InferResponse(BaseModel):
    output: str
    receipt: CarbonReceipt
    log_entry: LogEntry


class InferenceService:
    """Owns the hardware, enclave, grid feed and log behind the API."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.root = RootOfTrust(settings.manufacturer)
        self.accelerator = SimulatedAccelerator(settings.device_id, self.root)
        self.model = StubModel(settings.model_name)
        self.enclave = Enclave(
            self.accelerator, self.model, overhead_factor=settings.overhead_factor
        )
        self.grid = GridIntensityService()
        self.log = TransparencyLog(settings.log_id)

    def trust_anchors(self) -> TrustAnchors:
        return TrustAnchors(
            hardware_roots={self.root.name: self.root.verify_key.hex()},
            grid_issuers={self.grid.issuer: self.grid.verify_key.hex()},
            log_keys={self.log.log_id: self.log.verify_key.hex()},
        )

    def run_batch(self, batch: list[InferenceRequest]) -> list[InferResponse]:
        intensity = self.grid.current(self.settings.region)
        executions = self.enclave.execute(batch)
        receipts = [self.enclave.issue_receipt(e, intensity) for e in executions]
        indices = [self.log.append(r.digest()) for r in receipts]
        head = self.log.head()
        return [
            InferResponse(
                output=execution.output,
                receipt=receipt,
                log_entry=LogEntry(
                    inclusion=self.log.inclusion_proof(index, head.tree_size), tree_head=head
                ),
            )
            for execution, receipt, index in zip(executions, receipts, indices, strict=True)
        ]


class Batcher:
    """Groups concurrent requests into one enclave execution so batch apportionment applies."""

    def __init__(self, service: InferenceService) -> None:
        self._service = service
        self._queue: asyncio.Queue[tuple[InferenceRequest, asyncio.Future[InferResponse]]] = (
            asyncio.Queue()
        )
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def submit(self, request: InferenceRequest) -> InferResponse:
        future: asyncio.Future[InferResponse] = asyncio.get_running_loop().create_future()
        await self._queue.put((request, future))
        return await future

    async def _run(self) -> None:
        settings = self._service.settings
        while True:
            items = [await self._queue.get()]
            await asyncio.sleep(settings.batch_window_ms / 1000)
            while not self._queue.empty() and len(items) < settings.max_batch:
                items.append(self._queue.get_nowait())
            # A caller that was cancelled while queued has a cancelled future. Drop it so
            # it is neither metered nor logged, and so resolving it cannot kill this loop.
            items = [(request, future) for request, future in items if not future.done()]
            if not items:
                continue
            try:
                responses = self._service.run_batch([request for request, _ in items])
            except Exception as exc:
                for _, future in items:
                    if not future.done():
                        future.set_exception(exc)
                continue
            for (_, future), response in zip(items, responses, strict=True):
                if not future.done():
                    future.set_result(response)


def create_app(settings: Settings | None = None) -> FastAPI:
    service = InferenceService(settings or Settings())
    batcher = Batcher(service)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        batcher.start()
        try:
            yield
        finally:
            await batcher.stop()

    app = FastAPI(title="carbonreceipt", version="0.1.0", lifespan=lifespan)
    app.state.service = service

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/infer")
    async def infer(request: InferenceRequest) -> InferResponse:
        return await batcher.submit(request)

    @app.get("/v1/attestation")
    async def attestation() -> Attestation:
        return service.enclave.attestation

    @app.get("/v1/trust")
    async def trust(_: Request) -> TrustAnchors:
        return service.trust_anchors()

    @app.get("/v1/log/head")
    async def log_head() -> TreeHead:
        return service.log.head()

    @app.get("/v1/log/proof")
    async def log_proof(
        index: int = Query(ge=0), tree_size: int | None = Query(default=None, ge=1)
    ) -> InclusionProof:
        try:
            return service.log.inclusion_proof(index, tree_size)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/log/consistency")
    async def log_consistency(
        first: int = Query(ge=1), second: int | None = Query(default=None, ge=1)
    ) -> ConsistencyProof:
        try:
            return service.log.consistency_proof(first, second)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app
