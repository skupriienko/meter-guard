"""SQLite WAL Outbox Vault, O(1) Parity Reconciler, WORM Audit Chain, and MoR Licensing."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from meter_guard.models import (
    OutboxStatus,
    ParityDiscrepancy,
    ParityReport,
    ParityVerdict,
    QuantizedEvent,
    TelemetrySummary,
)
from meter_guard.quantizer import quantize_dahlia_decimal

_GENESIS_HASH = "0" * 64


def mint_offline_license_token(
    org: str,
    tier: str,
    exp_epoch: int,
    signing_secret: str,
) -> str:
    """Mint an offline-verifiable signed license token for air-gapped VPC deployments."""
    payload = json.dumps({"org": org, "tier": tier, "exp": exp_epoch}, separators=(",", ":"), sort_keys=True)
    b64 = base64.urlsafe_b64encode(payload.encode()).decode("ascii").rstrip("=")
    sig = hmac.new(signing_secret.encode(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"stripe_guard_offline_{b64}.{sig}"


def verify_offline_license_token(
    token: str,
    signing_secret: str,
    now_epoch: int | None = None,
) -> bool:
    """Verify an offline signed license token without network or database calls."""
    prefix = "stripe_guard_offline_"
    if not token or not token.startswith(prefix):
        return False
    body = token[len(prefix) :]
    if "." not in body:
        return False
    b64, sig = body.rsplit(".", 1)
    expected_sig = hmac.new(signing_secret.encode(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        return False

    padded = b64 + "=" * (-len(b64) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode())
    except (ValueError, UnicodeDecodeError):
        return False

    exp = claims.get("exp")
    if not isinstance(exp, int):
        return False
    current = int(time.time()) if now_epoch is None else now_epoch
    return exp > current


def _canonical_decimal_equal(left: str, right: str) -> bool:
    try:
        return Decimal(quantize_dahlia_decimal(left)) == Decimal(quantize_dahlia_decimal(right))
    except ValueError:
        return left == right


class OutboxVault:
    """SQLite WAL storage for idempotent meter outbox, webhook parity, WORM audit, and MoR keys."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        with contextlib.suppress(OSError):
            os.chmod(self.db_path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meter_outbox (
                    identifier TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    event_name TEXT NOT NULL,
                    quantized_value TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS delivered_webhooks (
                    identifier TEXT PRIMARY KEY,
                    event_name TEXT NOT NULL,
                    webhook_value TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    customer_email TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    api_token TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                );
                """
            )

    @staticmethod
    def _compute_worm_hash(
        created_at: str,
        event_kind: str,
        identifier: str,
        status: str,
        detail: str,
        prev_hash: str,
    ) -> str:
        payload = f"{created_at}|{event_kind}|{identifier}|{status}|{detail}|{prev_hash}"
        return hashlib.sha256(payload.encode()).hexdigest()

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        event_kind: str,
        identifier: str,
        status: str,
        detail: str,
    ) -> str:
        created_at = datetime.now(UTC).isoformat()
        row = conn.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = str(row["event_hash"]) if row is not None else _GENESIS_HASH
        event_hash = self._compute_worm_hash(created_at, event_kind, identifier, status, detail, prev_hash)
        conn.execute(
            """
            INSERT INTO audit_events (created_at, event_kind, identifier, status, detail, prev_hash, event_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (created_at, event_kind, identifier, status, detail, prev_hash, event_hash),
        )
        return event_hash

    def enqueue_meter_event(self, event: QuantizedEvent) -> QuantizedEvent:
        """Persist a quantized meter event idempotently in SQLite WAL outbox."""
        with contextlib.closing(self._connect()) as conn, conn:
            if event.status == OutboxStatus.INVALID_VALUE_REJECTED:
                self._append_audit(conn, "outbox_reject", event.identifier, event.status.value, event.reason)
                return event

            existing = conn.execute(
                "SELECT identifier FROM meter_outbox WHERE identifier = ?",
                (event.identifier,),
            ).fetchone()
            if existing is not None:
                replay = QuantizedEvent(
                    identifier=event.identifier,
                    tenant_id=event.tenant_id,
                    event_name=event.event_name,
                    raw_value=event.raw_value,
                    quantized_value=event.quantized_value,
                    status=OutboxStatus.IDEMPOTENT_SKIP_REPLAY,
                    reason="Duplicate identifier skipped",
                )
                self._append_audit(conn, "outbox_replay", event.identifier, replay.status.value, replay.reason)
                return replay

            now_iso = datetime.now(UTC).isoformat()
            conn.execute(
                """
                INSERT INTO meter_outbox (identifier, tenant_id, event_name, quantized_value, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event.identifier,
                    event.tenant_id,
                    event.event_name,
                    event.quantized_value,
                    event.status.value,
                    now_iso,
                ),
            )
            self._append_audit(conn, "outbox_insert", event.identifier, event.status.value, event.quantized_value)
            return event

    def record_delivered_webhook(self, identifier: str, event_name: str, webhook_value: str) -> bool:
        """Idempotently record a delivered Stripe meter webhook."""
        with contextlib.closing(self._connect()) as conn, conn:
            existing = conn.execute(
                "SELECT identifier FROM delivered_webhooks WHERE identifier = ?",
                (identifier,),
            ).fetchone()
            if existing is not None:
                return False
            now_iso = datetime.now(UTC).isoformat()
            conn.execute(
                """
                INSERT INTO delivered_webhooks (identifier, event_name, webhook_value, received_at)
                VALUES (?, ?, ?, ?)
                """,
                (identifier, event_name, webhook_value, now_iso),
            )
            self._append_audit(conn, "webhook_delivered", identifier, "recorded", webhook_value)
            return True

    def reconcile_parity(self) -> ParityReport:
        """Run O(1)-lookup parity reconciliation between meter_outbox and delivered_webhooks."""
        with contextlib.closing(self._connect()) as conn:
            outbox_rows = conn.execute("SELECT identifier, quantized_value FROM meter_outbox").fetchall()
            webhook_rows = conn.execute("SELECT identifier, webhook_value FROM delivered_webhooks").fetchall()

        outbox_map = {str(r["identifier"]): str(r["quantized_value"]) for r in outbox_rows}
        webhook_map = {str(r["identifier"]): str(r["webhook_value"]) for r in webhook_rows}

        exact_count = 0
        missing_count = 0
        drop_count = 0
        mismatch_count = 0
        discrepancies: list[ParityDiscrepancy] = []

        for ident, out_val in outbox_map.items():
            if ident not in webhook_map:
                missing_count += 1
                discrepancies.append(
                    ParityDiscrepancy(ident, ParityVerdict.MISSING_IN_STRIPE, out_val, None, "No webhook delivered")
                )
            elif _canonical_decimal_equal(out_val, webhook_map[ident]):
                exact_count += 1
            else:
                mismatch_count += 1
                discrepancies.append(
                    ParityDiscrepancy(
                        ident, ParityVerdict.VALUE_MISMATCH, out_val, webhook_map[ident], "Quantized value mismatch"
                    )
                )

        for ident, wh_val in webhook_map.items():
            if ident not in outbox_map:
                drop_count += 1
                discrepancies.append(
                    ParityDiscrepancy(
                        ident, ParityVerdict.SILENT_WEBHOOK_DROP, None, wh_val, "Webhook missing from local outbox"
                    )
                )

        return ParityReport(
            total_outbox=len(outbox_map),
            total_webhooks=len(webhook_map),
            exact_parity_count=exact_count,
            missing_in_stripe_count=missing_count,
            silent_webhook_drop_count=drop_count,
            value_mismatch_count=mismatch_count,
            discrepancies=tuple(discrepancies),
        )

    def verify_worm_chain(self) -> bool:
        """Verify cryptographic continuity of every audit event in the WORM chain."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT created_at, event_kind, identifier, status, detail, prev_hash, event_hash
                FROM audit_events ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = _GENESIS_HASH
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False
            recomputed = self._compute_worm_hash(
                created_at=str(row["created_at"]),
                event_kind=str(row["event_kind"]),
                identifier=str(row["identifier"]),
                status=str(row["status"]),
                detail=str(row["detail"]),
                prev_hash=expected_prev,
            )
            if recomputed != str(row["event_hash"]):
                return False
            expected_prev = recomputed
        return True

    def get_summary(self) -> TelemetrySummary:
        """Aggregate outbox, webhook, replay, rejection, and WORM integrity metrics."""
        with contextlib.closing(self._connect()) as conn:
            outbox_cnt = int(conn.execute("SELECT COUNT(*) FROM meter_outbox").fetchone()[0])
            webhook_cnt = int(conn.execute("SELECT COUNT(*) FROM delivered_webhooks").fetchone()[0])
            replay_cnt = int(
                conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_kind = 'outbox_replay'").fetchone()[0]
            )
            reject_cnt = int(
                conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_kind = 'outbox_reject'").fetchone()[0]
            )
        return TelemetrySummary(
            total_outbox_events=outbox_cnt,
            total_webhooks_delivered=webhook_cnt,
            idempotent_replays_prevented=replay_cnt,
            rejected_invalid_values=reject_cnt,
            worm_chain_valid=self.verify_worm_chain(),
        )

    def record_webhook_event(
        self,
        event_id: str,
        customer_email: str,
        plan_tier: str,
        amount_cents: int,
        event_type: str = "subscription.activated",
        target_token: str | None = None,
    ) -> dict[str, Any]:
        """Idempotently provision or revoke a commercial license key from a MoR webhook."""
        with contextlib.closing(self._connect()) as conn, conn:
            existing = conn.execute(
                "SELECT event_id, event_type, customer_email, plan_tier, amount_cents, api_token, status "
                "FROM webhook_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                return {
                    "event_id": str(existing["event_id"]),
                    "event_type": str(existing["event_type"]),
                    "customer_email": str(existing["customer_email"]),
                    "plan_tier": str(existing["plan_tier"]),
                    "amount_cents": int(existing["amount_cents"]),
                    "api_token": str(existing["api_token"]),
                    "status": str(existing["status"]),
                    "idempotent_replay": True,
                }

            if event_type in {"subscription.canceled", "subscription.past_due"}:
                if target_token:
                    conn.execute("UPDATE webhook_events SET status = 'revoked' WHERE api_token = ?", (target_token,))
                else:
                    conn.execute(
                        "UPDATE webhook_events SET status = 'revoked' WHERE customer_email = ?",
                        (customer_email,),
                    )
                token = target_token or ""
                status = "revoked"
            else:
                token = f"stripe_guard_live_{secrets.token_hex(16)}"
                status = "active"

            received_at = datetime.now(UTC).isoformat()
            conn.execute(
                """
                INSERT INTO webhook_events (
                    event_id, received_at, event_type, customer_email, plan_tier, amount_cents, api_token, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, received_at, event_type, customer_email, plan_tier, amount_cents, token, status),
            )
            return {
                "event_id": event_id,
                "event_type": event_type,
                "customer_email": customer_email,
                "plan_tier": plan_tier,
                "amount_cents": amount_cents,
                "api_token": token,
                "status": status,
                "idempotent_replay": False,
            }

    def verify_license_token(self, token: str, signing_secret: str | None = None) -> bool:
        """Verify either an online provisioned key or an offline signed VPC token."""
        if not token:
            return False
        if signing_secret and token.startswith("stripe_guard_offline_"):
            return verify_offline_license_token(token, signing_secret=signing_secret)
        if not token.startswith("stripe_guard_live_"):
            return False
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT api_token, status FROM webhook_events WHERE api_token = ? AND status = 'active'",
                (token,),
            ).fetchone()
        if row is None:
            return False
        return hmac.compare_digest(str(row["api_token"]), token)
