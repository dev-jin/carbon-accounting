import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from carbonreceipt import cli
from carbonreceipt.enclave import InferenceRequest
from carbonreceipt.server import Batcher, InferenceService, InferResponse, Settings, create_app
from carbonreceipt.tlog import ConsistencyProof, verify_consistency
from carbonreceipt.verifier import TrustAnchors, Verifier


@pytest.fixture
def client() -> TestClient:
    with TestClient(create_app(Settings(batch_window_ms=1))) as client:
        yield client


def test_infer_returns_verifiable_receipt(client: TestClient) -> None:
    anchors = TrustAnchors.model_validate(client.get("/v1/trust").json())
    body = client.post("/v1/infer", json={"prompt": "hello there", "max_tokens": 16}).json()
    response = InferResponse.model_validate(body)
    assert response.output
    assert Verifier(anchors).verify(response.receipt, response.log_entry) == list(Verifier.CHECKS)


def test_invalid_request_is_rejected(client: TestClient) -> None:
    assert client.post("/v1/infer", json={"prompt": ""}).status_code == 422
    assert client.post("/v1/infer", json={"prompt": "x", "max_tokens": 0}).status_code == 422


def test_log_grows_and_stays_consistent(client: TestClient) -> None:
    client.post("/v1/infer", json={"prompt": "first"})
    first = client.get("/v1/log/head").json()
    client.post("/v1/infer", json={"prompt": "second"})
    client.post("/v1/infer", json={"prompt": "third"})
    second = client.get("/v1/log/head").json()
    assert (first["tree_size"], second["tree_size"]) == (1, 3)

    proof = client.get("/v1/log/consistency", params={"first": 1, "second": 3}).json()
    assert verify_consistency(
        bytes.fromhex(first["root_hash"]),
        bytes.fromhex(second["root_hash"]),
        ConsistencyProof.model_validate(proof),
    )
    assert client.get("/v1/log/proof", params={"index": 5}).status_code == 404


def test_concurrent_requests_share_a_batch() -> None:
    app = create_app(Settings(batch_window_ms=20))

    async def fire() -> list[InferResponse]:
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://test") as http,
        ):
            calls = [http.post("/v1/infer", json={"prompt": f"prompt {i}"}) for i in range(4)]
            return [InferResponse.model_validate(r.json()) for r in await asyncio.gather(*calls)]

    responses = asyncio.run(fire())
    sizes = {r.receipt.energy.apportionment.batch_size for r in responses}
    assert sizes == {4}
    assert sum(r.receipt.energy.apportionment.share for r in responses) == pytest.approx(1.0)


def test_cancelled_request_does_not_stall_the_batcher() -> None:
    async def scenario() -> InferResponse:
        batcher = Batcher(InferenceService(Settings(batch_window_ms=20)))
        batcher.start()
        try:
            abandoned = asyncio.create_task(batcher.submit(InferenceRequest(prompt="gone")))
            await asyncio.sleep(0)
            abandoned.cancel()
            return await asyncio.wait_for(batcher.submit(InferenceRequest(prompt="next")), 1)
        finally:
            await batcher.stop()

    response = asyncio.run(scenario())
    assert response.receipt.energy.apportionment.batch_size == 1


def test_cli_verify_and_report(client: TestClient, tmp_path, capsys) -> None:
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps(client.get("/v1/trust").json()))
    receipt = tmp_path / "r.json"
    receipt.write_text(json.dumps(client.post("/v1/infer", json={"prompt": "cli"}).json()))

    assert cli.main(["verify", str(receipt), "--trust", str(trust)]) == 0
    assert capsys.readouterr().out.startswith("OK")

    assert cli.main(["report", str(receipt)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total"]["receipts"] == 1

    other = tmp_path / "other-trust.json"
    other.write_text(
        json.dumps(TrustAnchors(hardware_roots={}, grid_issuers={}, log_keys={}).model_dump())
    )
    assert cli.main(["verify", str(receipt), "--trust", str(other)]) == 1
    assert capsys.readouterr().out.startswith("FAIL")


def test_cli_verify_reports_unreadable_files_and_continues(
    client: TestClient, tmp_path, capsys
) -> None:
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps(client.get("/v1/trust").json()))
    good = tmp_path / "good.json"
    good.write_text(json.dumps(client.post("/v1/infer", json={"prompt": "cli"}).json()))
    not_json = tmp_path / "not-json.json"
    not_json.write_text("{")
    wrong_shape = tmp_path / "wrong-shape.json"
    wrong_shape.write_text(json.dumps({"receipt": {"version": 1}}))
    missing = tmp_path / "missing.json"

    files = [str(p) for p in (not_json, wrong_shape, missing, good)]
    assert cli.main(["verify", *files, "--trust", str(trust)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == ["FAIL", "FAIL", "FAIL", "OK"]
