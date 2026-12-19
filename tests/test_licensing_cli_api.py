"""Classic TDD tests for Dual-Mode Licensing, MoR Webhooks, FastAPI Control Plane, MCP, and CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import warnings
from pathlib import Path

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from fastapi.testclient import TestClient

from meter_guard.api import create_app
from meter_guard.cli import main as cli_main
from meter_guard.quantizer import prepare_meter_event
from meter_guard.storage import (
    OutboxVault,
    mint_offline_license_token,
    verify_offline_license_token,
)


def _sign_hmac(secret: str, raw_body: bytes) -> str:
    return hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()


def test_offline_signed_license_token_lifecycle() -> None:
    secret = "offline-vpc-signing-secret"
    token = mint_offline_license_token(
        org="acme-fintech",
        tier="enterprise-199",
        exp_epoch=int(time.time()) + 3600,
        signing_secret=secret,
    )
    assert token.startswith("stripe_guard_offline_")
    assert verify_offline_license_token(token, signing_secret=secret) is True
    assert verify_offline_license_token(token, signing_secret="wrong") is False

    tampered = token[:-4] + ("0000" if not token.endswith("0000") else "1111")
    assert verify_offline_license_token(tampered, signing_secret=secret) is False

    expired = mint_offline_license_token(
        org="acme-fintech",
        tier="enterprise-199",
        exp_epoch=int(time.time()) - 10,
        signing_secret=secret,
    )
    assert verify_offline_license_token(expired, signing_secret=secret) is False


def test_api_dual_mode_licensing_mor_webhook_and_revocation(tmp_path: Path) -> None:
    db_path = tmp_path / "api_guard.db"
    webhook_secret = "paddle-webhook-secret"
    signing_secret = "offline-signing-secret"
    app = create_app(
        db_path=db_path,
        webhook_secret=webhook_secret,
        signing_secret=signing_secret,
        require_license_for_pro=True,
    )
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["licensing_mode"] == "commercial_enforced"

    # Free endpoints work without license
    free_lint = client.post(
        "/v1/lint/code",
        json={"code": 'stripe.billing.MeterEvent.create(payload={"value": 0.3})', "filename": "a.py"},
    )
    assert free_lint.status_code == 200
    assert free_lint.json()["status"] == "FAIL"

    free_quant = client.post(
        "/v1/meters/quantize",
        json={"tenant_id": "t1", "event_name": "tokens", "event_ref": "r1", "raw_value": 0.1 + 0.2},
    )
    assert free_quant.status_code == 200
    assert free_quant.json()["quantized_value"] == "0.3"

    # Pro endpoints return HTTP 402 without license
    assert (
        client.post(
            "/v1/lint/code",
            json={"code": "x = 1", "filename": "a.py", "include_sarif": True},
        ).status_code
        == 402
    )
    assert (
        client.post(
            "/v1/meters/outbox",
            json={"tenant_id": "t1", "event_name": "tokens", "event_ref": "r1", "raw_value": "1.5"},
        ).status_code
        == 402
    )
    assert client.post("/v1/reconcile/parity", json={}).status_code == 402
    assert client.get("/v1/telemetry/summary").status_code == 402
    assert (
        client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "stripe_lint_code"}},
        ).status_code
        == 402
    )

    # MCP tools/list is free
    mcp_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert mcp_list.status_code == 200
    assert len(mcp_list.json()["result"]["tools"]) >= 2

    # MoR Webhook HMAC verification
    body = json.dumps(
        {
            "event_id": "evt_mor_001",
            "event_type": "subscription.activated",
            "customer_email": "billing@acme.io",
            "plan_tier": "enterprise-199",
            "amount_cents": 19900,
        }
    ).encode()
    assert client.post("/v1/webhooks/mor", content=body).status_code == 401
    assert client.post("/v1/webhooks/mor", content=body, headers={"X-MoR-Signature": "bad"}).status_code == 403

    sig = _sign_hmac(webhook_secret, body)
    resp1 = client.post("/v1/webhooks/mor", content=body, headers={"X-MoR-Signature": sig})
    assert resp1.status_code == 200
    token = resp1.json()["api_token"]
    assert token.startswith("stripe_guard_live_")
    assert resp1.json()["idempotent_replay"] is False

    # Idempotent replay
    resp2 = client.post("/v1/webhooks/mor", content=body, headers={"X-MoR-Signature": sig})
    assert resp2.status_code == 200
    assert resp2.json()["idempotent_replay"] is True
    assert resp2.json()["api_token"] == token

    assert client.post("/v1/license/verify", json={"license_key": token}).json()["valid"] is True

    # Pro endpoints succeed with X-Stripe-Guard-License
    headers = {"X-Stripe-Guard-License": token}
    outbox_resp = client.post(
        "/v1/meters/outbox",
        json={"tenant_id": "t1", "event_name": "tokens", "event_ref": "r1", "raw_value": "1.5"},
        headers=headers,
    )
    assert outbox_resp.status_code == 200
    assert outbox_resp.json()["status"] == "outbox_ready"
    ident = outbox_resp.json()["identifier"]

    reconcile_resp = client.post(
        "/v1/reconcile/parity",
        json={"delivered_webhooks": [{"identifier": ident, "event_name": "tokens", "value": "1.50"}]},
        headers=headers,
    )
    assert reconcile_resp.status_code == 200
    assert reconcile_resp.json()["exact_parity_count"] == 1

    summary_resp = client.get("/v1/telemetry/summary", headers=headers)
    assert summary_resp.status_code == 200
    assert summary_resp.json()["worm_chain_valid"] is True

    # Paddle-Signature format + revocation
    cancel_body = json.dumps(
        {
            "event_id": "evt_mor_cancel_001",
            "event_type": "subscription.canceled",
            "customer_email": "billing@acme.io",
            "api_token": token,
        }
    ).encode()
    ts = "1732700000"
    h1 = _sign_hmac(webhook_secret, f"{ts}:".encode() + cancel_body)
    cancel_resp = client.post(
        "/v1/webhooks/mor",
        content=cancel_body,
        headers={"Paddle-Signature": f"ts={ts};h1={h1}"},
    )
    assert cancel_resp.status_code == 200
    assert client.post("/v1/license/verify", json={"license_key": token}).json()["valid"] is False
    assert client.get("/v1/telemetry/summary", headers=headers).status_code == 402


def test_cli_lint_quantize_reconcile_verify_and_benchmark(
    tmp_path: Path,
    capsys: object,
) -> None:
    app_file = tmp_path / "bad_meter.py"
    app_file.write_text('stripe.billing.MeterEvent.create(payload={"value": 0.3})\n', encoding="utf-8")

    assert cli_main(["lint", str(app_file), "--fail-on-high", "--sarif"]) == 2
    assert (
        cli_main(["quantize", "0.30000000000000004", "--tenant", "t1", "--event-name", "e", "--event-ref", "r1"]) == 0
    )

    db_path = tmp_path / "cli.db"
    vault = OutboxVault(db_path)
    evt = prepare_meter_event("t1", "tokens", "ref_cli", "42.5")
    vault.enqueue_meter_event(evt)
    webhooks_file = tmp_path / "webhooks.json"
    webhooks_file.write_text(
        json.dumps([{"identifier": evt.identifier, "event_name": "tokens", "value": "42.5"}]),
        encoding="utf-8",
    )
    assert cli_main(["reconcile", str(db_path), "--webhooks", str(webhooks_file), "--json"]) == 0

    token = mint_offline_license_token("org", "enterprise-199", int(time.time()) + 600, "sec")
    assert cli_main(["verify-license", token, "--secret", "sec"]) == 0
    assert cli_main(["verify-license", token, "--secret", "bad"]) == 2
    assert cli_main(["benchmark", "--samples", "50", "--json"]) == 0
