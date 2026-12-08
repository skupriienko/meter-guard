# Architecture & Engineering Rationale (`meter-guard`)

## 1. Dual-Contour Architecture
- **Shift-Left (CI/CD AST & Polyglot Linter):** `StripeMeterLinter` inspects Python (`ast.NodeVisitor`), TypeScript/JavaScript, and Go Stripe meter instrumentation and webhook handlers before merge, emitting JSON and SARIF v2.1.0.
- **Shift-Right (Dahlia Quantizer, WAL Outbox & `O(1)` Parity Reconciler):** `quantize_dahlia_decimal` normalizes quantities to `<= 15` significant digits (`ROUND_HALF_UP`), `OutboxVault` enforces `identifier PRIMARY KEY` idempotency in SQLite WAL (`0600`), and `reconcile_parity` verifies exact parity against delivered Stripe webhooks.

## 2. First-Principles Engineering Rationale

### 1. CS / OS / Protocol Fundamentals
IEEE-754 binary64 floating-point cannot represent base-10 fractions such as `0.1 + 0.2` exactly, yielding `0.30000000000000004` (17 significant digits). Stripe API Dahlia (`2026-04-22`) enforces a strict `<= 15` significant-digit ceiling on meter event `value` strings. Quantizing in base-10 `Decimal` arithmetic (`ROUND_HALF_UP`) preserves exact decimal semantics, while `O(1)` hash-map reconciliation over SQLite WAL (`PRAGMA journal_mode=WAL`) guarantees durable, crash-safe outbox/webhook parity.

### 2. Threat Model / Failure Mode
Production usage-based billing fails in three costly ways: (a) IEEE-754 float tails or `> 15`-digit literals trigger HTTP `400` rejections from Stripe Dahlia, dropping billable usage; (b) network retries without deterministic `identifier` keys cause silent double-billing; and (c) `except Exception: return {"status": "ok"}` webhook handlers silently swallow delivery failures without DLQ persistence.

### 3. Engineering Trade-off & Design Choice
Pairing Shift-Left AST/polyglot static analysis with a local SQLite WAL outbox and `O(1)` parity reconciler avoids external message-broker dependencies (Kafka/RabbitMQ) while remaining compatible with Stripe Python SDK `v11+`, `stripe-node`, `stripe-go`, and Stripe API Dahlia (`2026-04-22`).

### 4. Language Runtime & Stdlib Implementation
The Python core requires zero external runtime dependencies (`ast`, `decimal.Decimal`, `hashlib`, `hmac`, `sqlite3` in WAL mode with `0o600` file permissions, `@dataclass(frozen=True, slots=True)`). The Rust data plane (`rust/src/lib.rs`) uses pure `std` Rust 2021 for zero-dependency cross-platform builds.

### 5. SDK / Package Use Cases & Edge Cases
Supports PyPI and `conda-forge` `noarch: python` packaging, air-gapped VPC offline license verification (`stripe_guard_offline_...`), non-finite/negative/boolean input rejection (`NaN`, `Inf`, `-1`, `True`), separator-safe `SHA-256` idempotency keys, and tamper-evident `SHA-256` WORM audit chains.
