# Carbon Accounting

Verifiable, per-request carbon accounting for machine-learning inference.

Each inference response includes a **carbon receipt**: a signed record of the
energy used by the request, the grid carbon intensity at that time, the model
that handled the request, and a hash of the request. The receipt is signed with
a key inside the accelerator's trusted execution environment (TEE), backed by a
hardware attestation chain, and recorded in an append-only Merkle log. A
customer or auditor can verify the receipt using public keys without needing
access to the provider's internal telemetry.

Most cloud emissions reporting today is based on monthly, account-level
estimates that external users cannot independently verify. This project explores
a different approach: measure emissions at request level and return the proof
with the response.

## What is real and what is simulated

The cryptography, receipt format, transparency log, and verifier are fully
implemented. The hardware layer is simulated because consumer-accessible
accelerator TEEs do not currently expose an attestable energy counter.
`accelerator.py` provides that simulated interface.

| Component | Status |
| --- | --- |
| Ed25519 signing, canonical JSON, attestation chain | real |
| RFC 6962 Merkle log with inclusion and consistency proofs | real |
| Receipt format, verifier, router, report aggregation | real |
| Accelerator energy meter and device key | simulated |
| Language model | deterministic stub |
| Grid carbon-intensity feed | signed, but generated from a static table with an hourly curve |

The simulated components can be replaced without changing the surrounding
interfaces. The enclave reads the meter, requests an accelerator quote, and
signs the receipt.

## How a request flows

```
client ──POST /v1/infer──▶ server ──batch──▶ enclave (TEE)
                                              │ read meter
                                              │ prefill ─ read meter
                                              │ decode  ─ read meter
                                              │ apportion energy across the batch
                                              │ grams = J × PUE / 3.6e6 × gCO2e/kWh
                                              │ sign receipt with enclave key
                                    log ◀─────┘ append sha256(receipt)
client ◀── output + receipt + inclusion proof + signed tree head
```

The receipt records:

- energy by phase (prefill / decode), energy per output token, and the batch
  apportionment rule and share used for the calculation
- the signed grid carbon-intensity value used and the resulting gCO2e
- the measured model identity and full attestation chain
  (manufacturer root → device certificate → enclave quote → receipt signing key)
- sha256 hashes of the request and response, without storing their contents

## Verification

`Verifier.verify` performs the following checks in order and stops on the first
failure:

1. **attestation-chain**: verifies that the device certificate is signed by a
   trusted manufacturer root, the quote is signed by the device key, and the
   quote certifies the receipt signing key
2. **model-identity**: verifies that the model named in the receipt matches the
   model measured by the quote
3. **receipt-signature**: verifies the receipt using the attested signing key
4. **carbon-intensity**: verifies the grid value against a trusted issuer,
   expected region, and issue-time validity
5. **arithmetic**: recomputes phase totals, per-token energy, and the carbon
   calculation
6. **log-inclusion**: verifies the signed tree head from a trusted log and proves
   that the receipt digest is included in the tree

In production, trust anchors such as the manufacturer root, grid issuer key, and
log public key would be distributed out of band. This project exposes them
through `GET /v1/trust` for convenience.

## Running it

```sh
uv sync
uv run carbonctl serve                       # http://127.0.0.1:8000
```

In another shell:

```sh
uv run carbonctl trust > trust.json
uv run carbonctl infer "why is the sky blue" --out r1.json
uv run carbonctl verify r1.json --trust trust.json
uv run carbonctl report r1.json
```

Other endpoints: `GET /v1/attestation`, `GET /v1/log/head`,
`GET /v1/log/proof?index=N`, `GET /v1/log/consistency?first=N&second=M`.

### Docker

```sh
make docker-build
make docker-run                              # http://127.0.0.1:8000
```

Pass server flags after the image name to override the defaults:

```sh
docker run --rm -p 8000:8000 carbonreceipt --region eu-north-1 --pue 1.1
```

The container keeps the simulated hardware keys and transparency log in memory.
Restarting it creates a new root of trust and clears the log, so fetch the trust
anchors again after each restart.

## Development

```sh
make test
make lint
```

## Layout

```
src/carbonreceipt/
  crypto.py        hashing, canonical JSON, Ed25519, SignedModel base
  attestation.py   root of trust, device certificate, quote, chain verification
  accelerator.py   simulated accelerator: energy meter, cost model, device key
  model.py         stub model with a manifest-based measurement
  energy.py        phases, batch apportionment, energy → CO2e
  grid.py          signed carbon-intensity data
  enclave.py       TEE: executes batches, meters phases, issues receipts
  receipt.py       CarbonReceipt schema
  tlog.py          Merkle log, inclusion and consistency proofs
  verifier.py      trust anchors and the independent verifier
  router.py        carbon-aware routing on verified receipts
  report.py        period aggregation for emissions disclosures
  server.py        FastAPI app with a micro-batcher
  cli.py           carbonctl
```
