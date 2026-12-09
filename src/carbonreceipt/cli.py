"""Command-line entry point: run the server, send requests, verify receipts, build reports."""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx
import uvicorn

from carbonreceipt.receipt import CarbonReceipt
from carbonreceipt.report import build_report
from carbonreceipt.server import InferResponse, Settings, create_app
from carbonreceipt.verifier import LogEntry, TrustAnchors, VerificationError, Verifier

DEFAULT_URL = "http://127.0.0.1:8000"


def cmd_serve(args: argparse.Namespace) -> int:
    settings = Settings(region=args.region, overhead_factor=args.pue)
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="info")
    return 0


def cmd_trust(args: argparse.Namespace) -> int:
    anchors = httpx.get(f"{args.url}/v1/trust", timeout=10).raise_for_status().json()
    print(json.dumps(anchors, indent=2))
    return 0


def cmd_infer(args: argparse.Namespace) -> int:
    payload = {"prompt": args.prompt, "max_tokens": args.max_tokens}
    body = httpx.post(f"{args.url}/v1/infer", json=payload, timeout=30).raise_for_status().json()
    response = InferResponse.model_validate(body)
    receipt = response.receipt
    print(response.output)
    print(
        f"\n{receipt.energy.total_joules:.3f} J "
        f"({receipt.energy.prefill_tokens} prompt + {receipt.energy.decode_tokens} output tokens, "
        f"{receipt.energy.per_token_joules * 1000:.1f} mJ/token) -> "
        f"{receipt.carbon.grams * 1000:.4f} mgCO2e "
        f"@ {receipt.carbon.intensity.grams_per_kwh:g} gCO2e/kWh in {receipt.region}",
        file=sys.stderr,
    )
    if args.out:
        args.out.write_text(json.dumps(body, indent=2))
        print(f"receipt written to {args.out}", file=sys.stderr)
    return 0


def _load_receipt(path: Path) -> tuple[CarbonReceipt, LogEntry | None]:
    data = json.loads(path.read_text())
    if "receipt" in data:
        response = InferResponse.model_validate(data)
        return response.receipt, response.log_entry
    return CarbonReceipt.model_validate(data), None


def cmd_verify(args: argparse.Namespace) -> int:
    verifier = Verifier(TrustAnchors.model_validate_json(args.trust.read_text()))
    failures = 0
    for path in args.files:
        try:
            receipt, entry = _load_receipt(path)
        except (OSError, ValueError) as exc:
            failures += 1
            reason = str(exc).splitlines()[0]
            print(f"FAIL {path}: cannot read receipt ({type(exc).__name__}: {reason})")
            continue
        try:
            checks = verifier.verify(receipt, entry)
        except VerificationError as exc:
            failures += 1
            print(f"FAIL {path}: {exc}")
            continue
        print(f"OK   {path}: {', '.join(checks)}")
    return 1 if failures else 0


def cmd_report(args: argparse.Namespace) -> int:
    receipts = [_load_receipt(path)[0] for path in args.files]
    start = args.since or datetime.min.replace(tzinfo=UTC)
    end = args.until or datetime.max.replace(tzinfo=UTC)
    report = build_report(receipts, start, end)
    print(report.model_dump_json(indent=2))
    return 0


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="carbonctl", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the inference server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--region", default="ca-central-1")
    serve.add_argument("--pue", type=float, default=1.2, help="datacenter overhead factor")
    serve.set_defaults(func=cmd_serve)

    trust = sub.add_parser("trust", help="fetch the server's trust anchors as JSON")
    trust.add_argument("--url", default=DEFAULT_URL)
    trust.set_defaults(func=cmd_trust)

    infer = sub.add_parser("infer", help="send a prompt and print the response and its receipt")
    infer.add_argument("prompt")
    infer.add_argument("--url", default=DEFAULT_URL)
    infer.add_argument("--max-tokens", type=int, default=64)
    infer.add_argument("--out", type=Path, help="write the full response, receipt included")
    infer.set_defaults(func=cmd_infer)

    verify = sub.add_parser("verify", help="verify saved receipts against trust anchors")
    verify.add_argument("files", nargs="+", type=Path)
    verify.add_argument("--trust", type=Path, required=True, help="trust anchors JSON file")
    verify.set_defaults(func=cmd_verify)

    report = sub.add_parser("report", help="aggregate receipts into an emissions report")
    report.add_argument("files", nargs="+", type=Path)
    report.add_argument("--since", type=_parse_datetime)
    report.add_argument("--until", type=_parse_datetime)
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
