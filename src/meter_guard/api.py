"""FastAPI Control Plane and MCP Server for Stripe Meter & Webhook Guard."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from meter_guard.linter import StripeMeterLinter
from meter_guard.quantizer import prepare_meter_event
from meter_guard.storage import OutboxVault


class LintCodeRequest(BaseModel):
    code: str
    filename: str = "app.py"
    include_sarif: bool = False


class MeterQuantizeRequest(BaseModel):
    tenant_id: str
    event_name: str
    event_ref: str
    raw_value: int | float | str


class DeliveredWebhookItem(BaseModel):
    identifier: str
    event_name: str = "meter.event"
    value: str


class ReconcileParityRequest(BaseModel):
    delivered_webhooks: list[DeliveredWebhookItem] = Field(default_factory=list)


class LicenseVerifyRequest(BaseModel):
    license_key: str


class McpRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = 1
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


def _verify_mor_signature(
    raw_body: bytes,
    webhook_secret: str,
    x_mor_signature: str | None,
    paddle_signature: str | None,
) -> None:
    if paddle_signature:
        parts = dict(item.split("=", 1) for item in paddle_signature.split(";") if "=" in item)
        ts = parts.get("ts", "")
        h1 = parts.get("h1", "")
        signed_payload = f"{ts}:".encode() + raw_body
        expected_h1 = hmac.new(webhook_secret.encode(), signed_payload, hashlib.sha256).hexdigest()
        if h1 and hmac.compare_digest(expected_h1, h1):
            return
        raise HTTPException(status_code=403, detail="Invalid Paddle-Signature HMAC-SHA256")

    if not x_mor_signature:
        raise HTTPException(status_code=401, detail="Missing X-MoR-Signature or Paddle-Signature header")

    expected_sig = hmac.new(webhook_secret.encode(), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, x_mor_signature):
        raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 webhook signature")


def _dispatch_mcp_tools_list(req_id: int | str | None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "tools": [
                {
                    "name": "stripe_lint_code",
                    "description": "Lint Python/TS/Go code for Stripe meter precision, idempotency, and webhook risks.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"code": {"type": "string"}, "filename": {"type": "string"}},
                        "required": ["code"],
                    },
                },
                {
                    "name": "stripe_quantize_meter",
                    "description": "Quantize a raw meter quantity to Stripe Dahlia 15-significant-digit Decimal.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tenant_id": {"type": "string"},
                            "event_name": {"type": "string"},
                            "event_ref": {"type": "string"},
                            "raw_value": {"type": ["string", "number"]},
                        },
                        "required": ["tenant_id", "event_name", "event_ref", "raw_value"],
                    },
                },
            ]
        },
    }


class _ControlPlaneService:
    """Encapsulates Control Plane handlers to keep FastAPI factory complexity minimal."""

    def __init__(
        self,
        vault: OutboxVault,
        webhook_secret: str,
        signing_secret: str,
        enforced: bool,
    ) -> None:
        self.vault = vault
        self.webhook_secret = webhook_secret
        self.signing_secret = signing_secret
        self.enforced = enforced
        self.linter = StripeMeterLinter()

    def verify_pro_license(self, license_token: str | None) -> None:
        if not self.enforced:
            return
        if not license_token or not self.vault.verify_license_token(
            license_token, signing_secret=self.signing_secret
        ):
            raise HTTPException(
                status_code=402,
                detail=(
                    "Commercial license required (>=200 employees or Enterprise Control Plane). "
                    "Pass a valid X-Stripe-Guard-License key provisioned via MoR checkout."
                ),
            )

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "meter-guard",
            "version": "1.0.0",
            "licensing_mode": "commercial_enforced" if self.enforced else "community_seed_under_200",
            "worm_chain_valid": self.vault.verify_worm_chain(),
        }

    def lint_code(self, req: LintCodeRequest, license_key: str | None) -> dict[str, Any]:
        if req.include_sarif:
            self.verify_pro_license(license_key)
        report = self.linter.lint_source(req.code, filename=req.filename)
        out = report.to_dict()
        if req.include_sarif:
            out["sarif"] = report.to_sarif()
        return out

    def quantize_meter(self, req: MeterQuantizeRequest) -> dict[str, Any]:
        return prepare_meter_event(req.tenant_id, req.event_name, req.event_ref, req.raw_value).to_dict()

    def enqueue_outbox(self, req: MeterQuantizeRequest, license_key: str | None) -> dict[str, Any]:
        self.verify_pro_license(license_key)
        evt = prepare_meter_event(req.tenant_id, req.event_name, req.event_ref, req.raw_value)
        return self.vault.enqueue_meter_event(evt).to_dict()

    def reconcile_parity(self, req: ReconcileParityRequest, license_key: str | None) -> dict[str, Any]:
        self.verify_pro_license(license_key)
        for item in req.delivered_webhooks:
            self.vault.record_delivered_webhook(item.identifier, item.event_name, item.value)
        return self.vault.reconcile_parity().to_dict()

    def telemetry_summary(self, license_key: str | None) -> dict[str, Any]:
        self.verify_pro_license(license_key)
        return self.vault.get_summary().to_dict()

    def verify_license(self, req: LicenseVerifyRequest) -> dict[str, bool]:
        return {"valid": self.vault.verify_license_token(req.license_key, signing_secret=self.signing_secret)}

    def handle_mor_webhook(
        self,
        raw_body: bytes,
        x_mor_signature: str | None,
        paddle_signature: str | None,
    ) -> dict[str, Any]:
        _verify_mor_signature(raw_body, self.webhook_secret, x_mor_signature, paddle_signature)
        payload = json.loads(raw_body.decode())
        return self.vault.record_webhook_event(
            event_id=str(payload["event_id"]),
            customer_email=str(payload.get("customer_email", "unknown@example.com")),
            plan_tier=str(payload.get("plan_tier", "enterprise-199")),
            amount_cents=int(payload.get("amount_cents", 19900)),
            event_type=str(payload.get("event_type", "subscription.activated")),
            target_token=payload.get("api_token"),
        )

    def handle_mcp(self, req: McpRequest, license_key: str | None) -> dict[str, Any]:
        if req.method == "tools/list":
            return _dispatch_mcp_tools_list(req.id)
        if req.method == "tools/call":
            self.verify_pro_license(license_key)
            name = req.params.get("name")
            args = req.params.get("arguments", {})
            if name == "stripe_lint_code":
                rep = self.linter.lint_source(str(args.get("code", "")), filename=str(args.get("filename", "app.py")))
                return {"jsonrpc": "2.0", "id": req.id, "result": rep.to_dict()}
            if name == "stripe_quantize_meter":
                evt = prepare_meter_event(
                    str(args.get("tenant_id", "default")),
                    str(args.get("event_name", "meter.event")),
                    str(args.get("event_ref", "ref")),
                    args.get("raw_value", "0"),
                )
                return {"jsonrpc": "2.0", "id": req.id, "result": evt.to_dict()}
        return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32601, "message": "Method not found"}}


def create_app(
    db_path: Path | None = None,
    webhook_secret: str | None = None,
    signing_secret: str | None = None,
    require_license_for_pro: bool | None = None,
) -> FastAPI:
    """Create the FastAPI Control Plane application instance."""
    resolved_db = db_path or (Path(tempfile.gettempdir()) / "meter_guard.db")
    resolved_webhook = webhook_secret or os.environ.get("STRIPE_GUARD_WEBHOOK_SECRET") or secrets.token_hex(32)
    resolved_signing = signing_secret or os.environ.get("STRIPE_GUARD_SIGNING_SECRET") or secrets.token_hex(32)
    enforced = (
        require_license_for_pro
        if require_license_for_pro is not None
        else os.environ.get("STRIPE_GUARD_ENFORCE_LICENSE", "0") == "1"
    )

    svc = _ControlPlaneService(OutboxVault(resolved_db), resolved_webhook, resolved_signing, enforced)
    app = FastAPI(title="Stripe Meter & Webhook Guard Control Plane", version="1.0.0")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return svc.health()

    @app.post("/v1/lint/code")
    def lint_code(
        req: LintCodeRequest,
        x_stripe_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.lint_code(req, x_stripe_guard_license)

    @app.post("/v1/meters/quantize")
    def quantize_meter(req: MeterQuantizeRequest) -> dict[str, Any]:
        return svc.quantize_meter(req)

    @app.post("/v1/meters/outbox")
    def enqueue_outbox(
        req: MeterQuantizeRequest,
        x_stripe_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.enqueue_outbox(req, x_stripe_guard_license)

    @app.post("/v1/reconcile/parity")
    def reconcile_parity(
        req: ReconcileParityRequest,
        x_stripe_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.reconcile_parity(req, x_stripe_guard_license)

    @app.get("/v1/telemetry/summary")
    def telemetry_summary(x_stripe_guard_license: str | None = Header(default=None)) -> dict[str, Any]:
        return svc.telemetry_summary(x_stripe_guard_license)

    @app.post("/v1/license/verify")
    def verify_license(req: LicenseVerifyRequest) -> dict[str, bool]:
        return svc.verify_license(req)

    @app.post("/v1/webhooks/mor")
    async def mor_webhook(
        request: Request,
        x_mor_signature: str | None = Header(default=None),
        paddle_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.handle_mor_webhook(await request.body(), x_mor_signature, paddle_signature)

    @app.post("/mcp")
    def mcp_endpoint(
        req: McpRequest,
        x_stripe_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return svc.handle_mcp(req, x_stripe_guard_license)

    return app
