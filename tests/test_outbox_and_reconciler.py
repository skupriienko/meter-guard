"""Classic TDD tests for SQLite WAL OutboxVault, Idempotency, Parity Reconciler, and WORM Chain."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

from meter_guard.models import OutboxStatus, ParityVerdict
from meter_guard.quantizer import prepare_meter_event
from meter_guard.storage import OutboxVault


def test_outbox_idempotency_prevents_double_billing_on_replay(tmp_path: Path) -> None:
    db_path = tmp_path / "outbox.db"
    vault = OutboxVault(db_path)

    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert str(mode).lower() == "wal"

    evt = prepare_meter_event("tenant_a", "tokens", "req_1", 0.1 + 0.2)
    first = vault.enqueue_meter_event(evt)
    assert first.status == OutboxStatus.OUTBOX_READY
    assert first.quantized_value == "0.3"

    replay = vault.enqueue_meter_event(evt)
    assert replay.status == OutboxStatus.IDEMPOTENT_SKIP_REPLAY
    assert replay.identifier == first.identifier


def test_outbox_rejects_invalid_value_and_tracks_summary(tmp_path: Path) -> None:
    vault = OutboxVault(tmp_path / "outbox.db")
    bad_evt = prepare_meter_event("tenant_a", "tokens", "req_bad", float("nan"))
    res = vault.enqueue_meter_event(bad_evt)
    assert res.status == OutboxStatus.INVALID_VALUE_REJECTED

    summary = vault.get_summary()
    assert summary.total_outbox_events == 0
    assert summary.rejected_invalid_values == 1
    assert summary.worm_chain_valid is True


def test_parity_reconciler_detects_exact_missing_drop_and_mismatch(tmp_path: Path) -> None:
    vault = OutboxVault(tmp_path / "parity.db")

    evt_exact = prepare_meter_event("t1", "api.calls", "ref_1", "10.5")
    evt_missing = prepare_meter_event("t1", "api.calls", "ref_2", "20")
    evt_mismatch = prepare_meter_event("t1", "api.calls", "ref_3", "30.25")
    vault.enqueue_meter_event(evt_exact)
    vault.enqueue_meter_event(evt_missing)
    vault.enqueue_meter_event(evt_mismatch)

    # Record delivered webhooks:
    assert vault.record_delivered_webhook(evt_exact.identifier, "api.calls", "10.50") is True
    # Duplicate webhook replay returns False
    assert vault.record_delivered_webhook(evt_exact.identifier, "api.calls", "10.50") is False
    # Value mismatch
    assert vault.record_delivered_webhook(evt_mismatch.identifier, "api.calls", "30.00") is True
    # Phantom webhook never recorded in outbox -> SILENT_WEBHOOK_DROP / orphan
    assert vault.record_delivered_webhook("phantom_id_999", "api.calls", "99") is True

    report = vault.reconcile_parity()
    assert report.total_outbox == 3
    assert report.total_webhooks == 3
    assert report.exact_parity_count == 1
    assert report.missing_in_stripe_count == 1
    assert report.silent_webhook_drop_count == 1
    assert report.value_mismatch_count == 1

    by_id = {d.identifier: d.verdict for d in report.discrepancies}
    assert by_id[evt_missing.identifier] == ParityVerdict.MISSING_IN_STRIPE
    assert by_id[evt_mismatch.identifier] == ParityVerdict.VALUE_MISMATCH
    assert by_id["phantom_id_999"] == ParityVerdict.SILENT_WEBHOOK_DROP


def test_worm_chain_detects_sqlite_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "worm.db"
    vault = OutboxVault(db_path)

    evt1 = prepare_meter_event("t1", "gpu.ms", "r1", 5)
    evt2 = prepare_meter_event("t1", "gpu.ms", "r2", 10)
    vault.enqueue_meter_event(evt1)
    vault.enqueue_meter_event(evt2)
    assert vault.verify_worm_chain() is True

    with contextlib.closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("UPDATE audit_events SET detail = 'tampered' WHERE id = 1")
    assert vault.verify_worm_chain() is False
