# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`meter-guard`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining an open-source core (**`Apache-2.0`**, [`LICENSE`](LICENSE)) with a commercial **Common Paper Software License Agreement (Version 1.0)** Cover Page and Billing Guardrail Additional Conditions (`$199.00/mo` Enterprise tier).

---

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following core components remain permanently free and open-source under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)), including for distribution via **PyPI**, **conda-forge**, and open-source CI pipelines:

- Local CLI commands (`meter-guard lint`, `quantize`, `reconcile`, `verify-license`, `benchmark`)
- Polyglot AST/regex billing linter (`StripeMeterLinter`) and Dahlia 15-significant-digit `Decimal` quantizer (`quantize_dahlia_decimal`)
- Deterministic SHA-256 idempotency key generator (`compute_idempotency_key`)
- Zero-dependency Rust crate (`rust/src/lib.rs`, `meter_guard_rs`)

---

## 2. Common Paper Software License Agreement (v1.0) — Cover Page & Commercial Tiers

For all commercial, enterprise, and Control Plane usage outside Section 1, this document serves as the **Cover Page** incorporating by reference the **Common Paper Software License Agreement Standard Terms Version 1.0** (`https://commonpaper.com/standards/software-license-agreement/1.0/`, the *"Standard Terms"*). In the event of any conflict, this Cover Page and the Additional Conditions in Section 3 prevail over the Standard Terms.

### 2.1 Community Seed Grant (`$0/mo`, `< 200` Employees — Free)
Subject to compliance with this Agreement, Licensor grants a **no-cost Community Seed License** for self-hosted internal use of the FastAPI Control Plane (`api.py`) and local `OutboxVault` (`storage.py`) (`STRIPE_GUARD_ENFORCE_LICENSE=0`) exclusively to:
1. Individual developers, open-source maintainers, and non-profit academic researchers; OR
2. Commercial organizations that, together with all corporate affiliates, employ **strictly fewer than 200 employees** (`< 200` total headcount) AND generate **less than $10M USD** in annual gross revenue, provided the deployment is for internal billing/engineering use only and is **not** resold as a hosted SaaS, MSP, or multi-tenant billing gateway.

### 2.2 Commercial Enterprise Subscription (`$199.00/mo` per Workspace / Gateway)
A paid commercial subscription (**`$199.00/month` per workspace/gateway**, provisioned via Merchant-of-Record `/v1/webhooks/mor` with an active `stripe_guard_live_...` or `stripe_guard_offline_...` token supplied in header `X-Stripe-Guard-License` when `STRIPE_GUARD_ENFORCE_LICENSE=1`) is **mandatory** where ANY of the following applies:
1. **200+ Employee Threshold:** Customer (including parent, subsidiary, or affiliated entities) has **200 or more employees** (`>= 200`) or **`>= $10M USD`** annual gross revenue.
2. **Production Outbox, Parity Reconciliation & Paid MCP Governance:** Production use of team-wide FastAPI/Docker outbox ingestion (`POST /v1/meters/outbox`), parity reconciliation (`POST /v1/reconcile/parity`), SARIF v2.1.0 CI gating (`include_sarif: true`), Paid MCP tool execution (`POST /mcp` `tools/call`), or SHA-256 WORM audit reports (`/v1/telemetry/summary`).
3. **Commercial Multi-Tenant / Managed Hosting:** Offering `meter-guard` Control Plane or metering-guardrail APIs to third parties as a hosted SaaS or embedded billing service.

### 2.3 General Cap Amount (Limitation of Liability)
To the maximum extent permitted by applicable law, Licensor's total cumulative liability arising out of or relating to this Agreement or the Software shall not exceed the **General Cap Amount**, equal to **100% of the subscription fees actually paid by Customer to Licensor (or its Merchant-of-Record) in the twelve (12) months immediately preceding the event giving rise to liability** (or **$100.00 USD** aggregate for `$0` Community Seed or evaluation use).

### 2.4 Enforcement & Fulfillment
- Unlicensed commercial calls to Pro/Enterprise endpoints under `STRIPE_GUARD_ENFORCE_LICENSE=1` return `HTTP 402 Payment Required`.
- Subscriptions are processed automatically through our **Merchant-of-Record (Paddle; `$199.00/mo`, global VAT/Sales Tax handled automatically)**, which triggers a signed `HMAC-SHA256` webhook (`/v1/webhooks/mor`) to issue an instant `stripe_guard_live_...` license key with zero manual onboarding.
- Supported verification modes include online key validation (`POST /v1/license/verify`) and offline cryptographically signed tokens (`stripe_guard_offline_...`) for air-gapped VPCs.

---

## 3. Additional Conditions (Billing Non-Reliance & `"AS IS"` Disclaimer)

1. **Technical Guardrail Aid Only:** `meter-guard` is an automated static linter, decimal quantizer, and local outbox/parity guardrail. Customer remains solely responsible for configuring Stripe Billing Meters, webhook endpoints, idempotency policies, and revenue recognition audits.
2. **Warranty Disclaimer (`"AS IS"`):** THE SOFTWARE IS PROVIDED **`"AS IS"`** AND `"AS AVAILABLE"` WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR NON-INFRINGEMENT.
3. **Exclusion of Billing Discrepancies & Consequential Damages:** IN NO EVENT SHALL LICENSOR BE LIABLE FOR ANY **STRIPE BILLING DISCREPANCIES, OVERBILLING, UNDERBILLING, DROPPED WEBHOOKS, LOST PROFITS, LOST REVENUE, OR INDIRECT, INCIDENTAL, SPECIAL, OR CONSEQUENTIAL DAMAGES**, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

---

## 4. Attribution (`CC BY 4.0`)

The Commercial Cover Page framework in Section 2 incorporates the **Common Paper Software License Agreement Standard Terms Version 1.0** by **Common Paper, Inc.** (`https://commonpaper.com`), licensed under **CC BY 4.0** (`https://creativecommons.org/licenses/by/4.0/`). Sections 1, 2.1-2.4, and 3 constitute Licensor's Cover Page selections and Additional Conditions.
