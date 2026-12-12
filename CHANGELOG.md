# Changelog

All notable changes to `meter-guard` are documented in this file.

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

### Changed
- Renamed package and CLI from `stripe-meter-webhook-guard` / `stripe-meter-guard` to `meter-guard` (`meter_guard`, `meter-lint`, `meter-guard-rs`).
- Made `examples/safe_billing.py` and `examples/unsafe_billing.py` runnable standalone without `stripe-python` installed.
- Excluded dotfiles from `test_repository_is_strictly_english_only_with_zero_internal_leakage`.
- Added `docs/spec.md` and polished `README.md`.

## [1.0.0] - 2026-11-27

### Added
- **Dahlia 15-Significant-Digit Quantizer (`quantizer.py`):** Exact `Decimal` quantization with `ROUND_HALF_UP`, IEEE-754 float tail elimination, non-finite/negative rejection, and deterministic `SHA-256` idempotency key generation.
- **Polyglot AST & Regex Linter (`linter.py`):** Python `ast.NodeVisitor` and TypeScript/Go scanner with SARIF v2.1.0 output (`SMG-FLOAT-VALUE`, `SMG-PRECISION-OVERFLOW`, `SMG-MISSING-IDENTIFIER`, `SMG-SILENT-WEBHOOK-DROP`, `SMG-HIDDEN-UNICODE`).
- **SQLite WAL Outbox & Parity Vault (`storage.py`):** Idempotent `meter_outbox`, `O(1)` `reconcile_parity()`, `SHA-256` WORM `audit_events`, Paddle/MoR webhooks, and offline VPC license tokens.
- **FastAPI Control Plane & MCP Server (`api.py`):** Dual-mode licensing (`$0` `< 200` employees / `$199.00/mo` Enterprise), `/v1/meters/outbox`, `/v1/reconcile/parity`, `/v1/telemetry/summary`, and `/mcp`.
- **Zero-Dependency Rust Crate (`rust/`):** Pure `std` Rust 2021 15-significant-digit decimal normalizer and `SplitMix64` idempotency deduplicator (`stripe-meter-guard-rs`).
