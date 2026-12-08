# `meter-guard`

![Version](https://img.shields.io/badge/version-1.0.1-blue)

**One IEEE-754 float tail (`0.30000000000000004`), one missing `identifier` on a retry, or one swallowed `except Exception:` in a webhook handler silently drops or double-bills your Stripe usage.**

`meter-guard` is a zero-dependency Python guardrail (with an optional pure-`std` Rust data plane) that stops Stripe Billing Meter revenue leaks before deploy and reconciles every event after.

## Why Teams Hit This in Production

- **Stripe Dahlia (`2026-04-22`) rejects `> 15` significant digits:** `0.1 + 0.2` in Python/JS produces `0.30000000000000004` (17 significant digits) and triggers HTTP `400`, dropping billable usage.
- **Retries without deterministic `identifier` keys double-bill:** Network timeouts replay the same meter event twice unless `identifier` is derived deterministically per tenant/event/ref.
- **Swallowed webhook exceptions hide delivery drift:** `except Exception: return {"status": "ok"}` masks dropped or mismatched Stripe meter webhooks until end-of-month finance reconciliation.

## Verified Examples

### CLI

```bash
# Lint billing code (JSON or SARIF v2.1.0)
meter-guard lint examples/unsafe_billing.py --fail-on-high --sarif

# Quantize a raw meter quantity for Stripe Dahlia (2026-04-22)
meter-guard quantize 0.30000000000000004 --tenant acme --event-name api.tokens --event-ref req_42

# Reconcile local SQLite outbox against delivered webhooks
meter-guard reconcile outbox.db --webhooks examples/sample_webhooks.json --json

# Run throughput/latency benchmark
meter-guard benchmark --samples 1000 --json
```

### Python

```bash
python examples/safe_billing.py
```

```python
from meter_guard.quantizer import compute_idempotency_key, quantize_dahlia_decimal

value = quantize_dahlia_decimal(0.1 + 0.2)  # "0.3"
identifier = compute_idempotency_key("acme", "api_requests", "req_42")
```

## Technical Architecture & Specialist Reference

- **Dahlia Quantizer (`meter_guard.quantizer`):** Base-10 `Decimal` quantization (`ROUND_HALF_UP`, `<= 15` significant digits), strict rejection of `bool`/`NaN`/`Inf`/negative values, and separator-safe `SHA-256` idempotency keys.
- **Shift-Left AST & Polyglot Linter (`meter_guard.linter`):** Python `ast.NodeVisitor` plus TypeScript/JS and Go scanners emitting JSON and SARIF v2.1.0 (`SMG-FLOAT-VALUE`, `SMG-PRECISION-OVERFLOW`, `SMG-MISSING-IDENTIFIER`, `SMG-SILENT-WEBHOOK-DROP`, `SMG-HIDDEN-UNICODE`).
- **SQLite WAL Outbox & `O(1)` Parity Reconciler (`meter_guard.storage`):** `OutboxVault` with `identifier PRIMARY KEY` idempotency (`IDEMPOTENT_SKIP_REPLAY`), `0o600` WAL storage, `EXACT_PARITY` / `MISSING_IN_STRIPE` / `SILENT_WEBHOOK_DROP` / `VALUE_MISMATCH` classification, and `SHA-256` WORM audit chain.
- **Optional Control Plane (`meter_guard.api`) & Rust Crate (`rust/`):** FastAPI + MCP endpoints (`meter-guard[api]`) and pure-`std` Rust 2021 `meter-guard-rs` CLI/library (`normalize_dahlia_decimal`, `SplitMix64` `IdempotencyDeduplicator`).
- **Full Spec:** See [docs/spec.md](docs/spec.md) and [docs/ARCHITECTURE_AND_USAGE.md](docs/ARCHITECTURE_AND_USAGE.md).

## When NOT to Use

- You only use flat-rate Stripe Subscriptions with zero usage-based `MeterEvent` ingestion.
- You already run a dedicated transactional outbox + warehouse billing reconciliation pipeline and do not need local SQLite WAL parity checks or CI AST linting.

## Licensing

- **Open-Source Core (`Apache-2.0`, [`LICENSE`](LICENSE)):** CLI, quantizer, AST/polyglot linter, and Rust crate.
- **Commercial Control Plane (`Common Paper SLA v1.0`, [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md)):** Free Community Seed Grant for `< 200` employees (`STRIPE_GUARD_ENFORCE_LICENSE=0`); `$199.00/mo` Enterprise subscription for `>= 200` employees, production outbox/parity APIs, SARIF CI gating, and Paid MCP tools (`STRIPE_GUARD_ENFORCE_LICENSE=1`).

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
