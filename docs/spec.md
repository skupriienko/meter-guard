# `meter-guard` Specification (`v1.0.1`)

## 1. Purpose
`meter-guard` prevents silent revenue loss and double-billing in Stripe Billing Meter integrations by enforcing Stripe API Dahlia (`2026-04-22`) precision limits, deterministic idempotency keys, static AST/polyglot checks, and SQLite WAL outbox-to-webhook reconciliation.

## 2. Dahlia 15-Significant-Digit Quantizer (`meter_guard.quantizer`)
- `quantize_dahlia_decimal(value: int | float | str | Decimal) -> str`:
  - Rejects `bool`, `NaN`, `Inf`, `-Inf`, and negative numbers (`ValueError`).
  - Converts `float` via `str(value)` into `Decimal` to avoid binary64 representation noise.
  - Rounds to `<= 15` significant digits using `ROUND_HALF_UP` and strips trailing fractional zeros.
- `compute_idempotency_key(tenant_id: str, event_name: str, event_ref: str) -> str`:
  - Computes a collision-safe `SHA-256` hex digest with length-prefixed/separator-safe framing.
- `prepare_meter_event(tenant_id: str, event_name: str, event_ref: str, value: ...) -> QuantizedEvent`:
  - Produces an immutable `QuantizedEvent` with `OutboxStatus`.

## 3. Shift-Left AST & Polyglot Linter (`meter_guard.linter`)
- `StripeMeterLinter` inspects Python (`ast.NodeVisitor`), TypeScript/JavaScript, and Go source files.
- Rules:
  - `SMG-FLOAT-VALUE`: Float literal passed as meter `value`.
  - `SMG-PRECISION-OVERFLOW`: Literal exceeding 15 significant digits.
  - `SMG-MISSING-IDENTIFIER`: `meter_events.create` / `meterEvents.create` / `MeterEvent.create` missing `identifier`.
  - `SMG-SILENT-WEBHOOK-DROP`: `except` / `catch` block returning success or passing without re-raising/logging.
  - `SMG-HIDDEN-UNICODE`: Bidirectional control characters in source files.
- Outputs JSON (`LintReport.to_dict()`) and SARIF v2.1.0 (`LintReport.to_sarif()`).

## 4. SQLite WAL Outbox & Parity Reconciler (`meter_guard.storage`)
- `OutboxVault(db_path)`:
  - SQLite with `PRAGMA journal_mode=WAL` and `0o600` file permissions.
  - `meter_outbox` table keyed by `identifier PRIMARY KEY` prevents duplicate replay (`IDEMPOTENT_SKIP_REPLAY`).
  - `reconcile_parity()` classifies events in `O(1)` hash-map lookup as `EXACT_PARITY`, `MISSING_IN_STRIPE`, `SILENT_WEBHOOK_DROP`, or `VALUE_MISMATCH`.
  - `audit_events` maintains a tamper-evident `SHA-256` WORM hash chain.
  - `verify_offline_license_token()` validates HMAC-signed air-gapped VPC tokens.

## 5. CLI (`meter-guard` / `meter-lint`) & Control Plane (`meter_guard.api`)
- CLI subcommands: `lint`, `quantize`, `reconcile`, `verify-license`, `benchmark`.
- Optional FastAPI/MCP control plane (`pip install meter-guard[api]`): `/v1/meters/outbox`, `/v1/reconcile/parity`, `/v1/telemetry/summary`, `/mcp`.
- Dual-mode licensing: Community Seed Grant (`$0/mo`, `< 200` employees, `STRIPE_GUARD_ENFORCE_LICENSE=0`) and Enterprise (`$199.00/mo`, `STRIPE_GUARD_ENFORCE_LICENSE=1`).

## 6. Rust Data Plane (`rust/`)
- Pure-`std` Rust 2021 crate `meter-guard-rs` (`lib` `meter_guard_rs`, `bin` `meter-guard-rs`) providing `normalize_dahlia_decimal` and `IdempotencyDeduplicator` (`SplitMix64`).
