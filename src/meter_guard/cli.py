"""Zero-dependency CLI for meter-guard (meter-guard / meter-lint)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from meter_guard.linter import StripeMeterLinter
from meter_guard.quantizer import prepare_meter_event
from meter_guard.storage import OutboxVault, verify_offline_license_token


def _cmd_lint(args: argparse.Namespace) -> int:
    report = StripeMeterLinter().lint_file(Path(args.target))
    if args.sarif:
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"==> Stripe Meter Lint: {report.status} ({len(report.findings)} findings)")
        for f in report.findings:
            print(f"    [{f.severity.value.upper()}] {f.rule_id} line {f.line}: {f.message}")

    if args.fail_on_high and report.high_or_critical_count > 0:
        return 2
    return 0


def _cmd_quantize(args: argparse.Namespace) -> int:
    evt = prepare_meter_event(args.tenant, args.event_name, args.event_ref, args.value)
    print(json.dumps(evt.to_dict(), indent=2))
    return 0 if evt.status.value != "invalid_value_rejected" else 2


def _cmd_reconcile(args: argparse.Namespace) -> int:
    vault = OutboxVault(Path(args.db_path))
    if args.webhooks:
        raw = json.loads(Path(args.webhooks).read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else raw.get("webhooks", [])
        for item in items:
            vault.record_delivered_webhook(
                str(item["identifier"]),
                str(item.get("event_name", "meter.event")),
                str(item["value"]),
            )
    report = vault.reconcile_parity()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"Parity: exact={report.exact_parity_count} missing={report.missing_in_stripe_count} "
            f"drops={report.silent_webhook_drop_count} mismatch={report.value_mismatch_count}"
        )
    return 0


def _cmd_verify_license(args: argparse.Namespace) -> int:
    secret = args.secret or os.environ.get("STRIPE_GUARD_SIGNING_SECRET", "")
    valid = verify_offline_license_token(args.token, signing_secret=secret)
    print(json.dumps({"valid": valid}))
    return 0 if valid else 2


def _cmd_benchmark(args: argparse.Namespace) -> int:
    latencies_ms: list[float] = []
    for i in range(args.samples):
        t0 = time.perf_counter()
        prepare_meter_event("bench_tenant", "api.tokens", f"req_{i}", 0.1 + 0.2 + i * 0.001)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p99_idx = min(len(latencies_ms) - 1, int(0.99 * len(latencies_ms)))
    result = {
        "samples": args.samples,
        "p50_ms": round(latencies_ms[len(latencies_ms) // 2], 4),
        "p99_ms": round(latencies_ms[p99_idx], 4),
        "max_ms": round(latencies_ms[-1], 4),
    }
    if args.json:
        print(json.dumps(result))
    else:
        print(f"Benchmark ({args.samples} samples): p50={result['p50_ms']}ms p99={result['p99_ms']}ms")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meter-guard",
        description="Stripe Billing Meter Dahlia Quantizer, AST Linter & Webhook Parity Guard CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="Lint Python/TS/Go source file for Stripe meter risks")
    p_lint.add_argument("target", help="Path to source file")
    p_lint.add_argument("--json", action="store_true", help="Output JSON report")
    p_lint.add_argument("--sarif", action="store_true", help="Output SARIF v2.1.0 report")
    p_lint.add_argument("--fail-on-high", action="store_true", help="Exit 2 on HIGH/CRITICAL findings")

    p_quant = sub.add_parser("quantize", help="Quantize a meter quantity to Stripe Dahlia 15-sig-digit Decimal")
    p_quant.add_argument("value", help="Raw numeric value")
    p_quant.add_argument("--tenant", default="default_tenant")
    p_quant.add_argument("--event-name", default="api.requests")
    p_quant.add_argument("--event-ref", default="evt_001")
    p_quant.add_argument("--json", action="store_true", help="Output JSON")

    p_rec = sub.add_parser("reconcile", help="Reconcile SQLite outbox against delivered Stripe webhooks")
    p_rec.add_argument("db_path", help="Path to SQLite WAL OutboxVault database")
    p_rec.add_argument("--webhooks", default="", help="Optional JSON file of delivered webhooks")
    p_rec.add_argument("--json", action="store_true", help="Output JSON parity report")

    p_lic = sub.add_parser("verify-license", help="Verify an offline signed license token")
    p_lic.add_argument("token", help="Offline license token")
    p_lic.add_argument("--secret", default="", help="Signing secret (or STRIPE_GUARD_SIGNING_SECRET)")

    p_bench = sub.add_parser("benchmark", help="Run Dahlia quantizer & SHA-256 keyer latency benchmark")
    p_bench.add_argument("--samples", type=int, default=500)
    p_bench.add_argument("--json", action="store_true", help="Output JSON metrics")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    dispatch = {
        "lint": _cmd_lint,
        "quantize": _cmd_quantize,
        "reconcile": _cmd_reconcile,
        "verify-license": _cmd_verify_license,
        "benchmark": _cmd_benchmark,
    }
    handler = dispatch.get(args.command)
    return handler(args) if handler is not None else 1


if __name__ == "__main__":
    sys.exit(main())
