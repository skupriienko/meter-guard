"""Classic TDD tests for Stripe Dahlia 15-digit Decimal quantizer and AST/polyglot linter."""

from __future__ import annotations

from decimal import Decimal

import pytest

from meter_guard.linter import StripeMeterLinter
from meter_guard.models import OutboxStatus, Severity
from meter_guard.quantizer import (
    compute_idempotency_key,
    prepare_meter_event,
    quantize_dahlia_decimal,
)


def test_quantize_dahlia_eliminates_ieee754_float_tails() -> None:
    assert quantize_dahlia_decimal(0.1 + 0.2) == "0.3"
    assert quantize_dahlia_decimal("0.30000000000000004") == "0.3"
    assert quantize_dahlia_decimal(Decimal("1234567890.123456789")) == "1234567890.12346"
    assert quantize_dahlia_decimal("0.000000000000001") == "0.000000000000001"
    assert quantize_dahlia_decimal("100.000") == "100"
    assert quantize_dahlia_decimal(0) == "0"


def test_quantize_dahlia_rounds_half_up_and_avoids_scientific_notation() -> None:
    assert quantize_dahlia_decimal("1234567890123456") == "1234567890123460"
    assert quantize_dahlia_decimal("1.234567890123455") == "1.23456789012346"
    assert "e" not in quantize_dahlia_decimal("1e-10").lower()
    assert quantize_dahlia_decimal("1e-10") == "0.0000000001"


@pytest.mark.parametrize(
    "bad_value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        -1,
        -0.01,
        "-5.0",
        "NaN",
        "Infinity",
        "not-a-number",
        "",
        "   ",
        True,
        False,
    ],
)
def test_quantize_dahlia_rejects_invalid_and_non_finite_values(bad_value: object) -> None:
    with pytest.raises(ValueError):
        quantize_dahlia_decimal(bad_value)  # type: ignore[arg-type]


def test_compute_idempotency_key_is_deterministic_and_collision_safe() -> None:
    k1 = compute_idempotency_key("tenant_1", "api.tokens", "req_99")
    k2 = compute_idempotency_key("tenant_1", "api.tokens", "req_99")
    assert k1 == k2
    assert len(k1) == 32
    assert all(ch in "0123456789abcdef" for ch in k1)

    # Separator boundary safety
    k_a = compute_idempotency_key("a:b", "c", "d")
    k_b = compute_idempotency_key("a", "b:c", "d")
    assert k_a != k_b

    with pytest.raises(ValueError):
        compute_idempotency_key("", "api.tokens", "req_99")


def test_prepare_meter_event_marks_invalid_values_rejected() -> None:
    ok_evt = prepare_meter_event("t1", "gpu.seconds", "job_1", 0.1 + 0.2)
    assert ok_evt.status == OutboxStatus.OUTBOX_READY
    assert ok_evt.quantized_value == "0.3"

    bad_evt = prepare_meter_event("t1", "gpu.seconds", "job_2", -42.5)
    assert bad_evt.status == OutboxStatus.INVALID_VALUE_REJECTED
    assert "negative" in bad_evt.reason.lower()


def test_python_ast_linter_flags_float_precision_missing_identifier_and_silent_drop() -> None:
    bad_code = """
import stripe

def record_usage(customer_id: str):
    stripe.billing.MeterEvent.create(
        event_name="api_requests",
        payload={"stripe_customer_id": customer_id, "value": 0.3},
    )

def handle_webhook(request):
    try:
        process_event(request)
    except Exception:
        return {"status": "ok"}
"""
    linter = StripeMeterLinter()
    report = linter.lint_source(bad_code, filename="billing.py")
    assert report.status == "FAIL"
    rule_ids = {f.rule_id for f in report.findings}
    assert "SMG-FLOAT-VALUE" in rule_ids
    assert "SMG-MISSING-IDENTIFIER" in rule_ids
    assert "SMG-SILENT-WEBHOOK-DROP" in rule_ids
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_python_ast_linter_flags_precision_overflow_and_hidden_unicode() -> None:
    bad_code = (
        'stripe.v2.billing.meter_events.create(\n'
        '    identifier="evt_1",\n'
        '    event_name="tokens",\n'
        '    payload={"value": "1234567890.1234567"},\n'
        ')\n'
        '# hidden\u200bcomment\n'
    )
    linter = StripeMeterLinter()
    report = linter.lint_source(bad_code, filename="meter.py")
    assert report.status == "FAIL"
    rule_ids = {f.rule_id for f in report.findings}
    assert "SMG-PRECISION-OVERFLOW" in rule_ids
    assert "SMG-HIDDEN-UNICODE" in rule_ids
    assert any(f.severity == Severity.CRITICAL for f in report.findings)


def test_polyglot_ts_and_go_linter_catches_unsafe_meter_calls() -> None:
    ts_code = """
await stripe.billing.meterEvents.create({
  event_name: "ai_tokens",
  payload: { stripe_customer_id: custId, value: 12.345 }
});
try {
  await handleInvoice();
} catch (err) {
  return res.status(200).json({ received: true });
}
"""
    go_code = """
_, err := sc.V1BillingMeterEvents.Create(ctx, &stripe.BillingMeterEventParams{
    EventName: stripe.String("storage_gb"),
    Payload: map[string]string{"value": "0.12345678901234567"},
})
"""
    linter = StripeMeterLinter()
    ts_report = linter.lint_source(ts_code, filename="webhook.ts")
    assert ts_report.status == "FAIL"
    ts_rules = {f.rule_id for f in ts_report.findings}
    assert "SMG-FLOAT-VALUE" in ts_rules
    assert "SMG-MISSING-IDENTIFIER" in ts_rules
    assert "SMG-SILENT-WEBHOOK-DROP" in ts_rules

    go_report = linter.lint_source(go_code, filename="meter.go")
    assert go_report.status == "FAIL"
    go_rules = {f.rule_id for f in go_report.findings}
    assert "SMG-PRECISION-OVERFLOW" in go_rules
    assert "SMG-MISSING-IDENTIFIER" in go_rules


def test_python_ast_linter_passes_safe_dahlia_code() -> None:
    safe_code = """
from decimal import Decimal
import logging
import stripe

logger = logging.getLogger(__name__)

def record_usage(customer_id: str, idempotency_key: str) -> None:
    stripe.billing.MeterEvent.create(
        identifier=idempotency_key,
        event_name="api_requests",
        payload={"stripe_customer_id": customer_id, "value": "0.3"},
    )

def handle_webhook(request):
    try:
        return process_event(request)
    except Exception as exc:
        logger.exception("Webhook failed: %s", exc)
        raise
"""
    report = StripeMeterLinter().lint_source(safe_code, filename="safe_billing.py")
    assert report.status == "PASS"
    assert report.findings == ()
