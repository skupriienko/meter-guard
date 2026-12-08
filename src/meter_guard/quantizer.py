"""Stripe API Dahlia (2026-04-22) 15-significant-digit Decimal quantizer and idempotency keyer."""

from __future__ import annotations

import hashlib
from decimal import ROUND_HALF_UP, Context, Decimal, InvalidOperation

from meter_guard.models import OutboxStatus, QuantizedEvent

_DAHLIA_MAX_SIG_DIGITS = 15
_DAHLIA_CTX = Context(prec=_DAHLIA_MAX_SIG_DIGITS, rounding=ROUND_HALF_UP)


def _parse_raw_decimal(raw_value: int | float | str | Decimal) -> Decimal:
    if isinstance(raw_value, bool):
        raise ValueError("Boolean values are not valid Stripe meter quantities")
    if isinstance(raw_value, Decimal):
        dec = raw_value
    elif isinstance(raw_value, int):
        dec = Decimal(raw_value)
    elif isinstance(raw_value, float):
        dec = Decimal(str(raw_value))
    elif isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            raise ValueError("Empty string is not a valid Stripe meter quantity")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"Non-numeric meter quantity: {raw_value!r}") from exc
    else:
        raise ValueError(f"Unsupported meter quantity type: {type(raw_value).__name__}")

    if not dec.is_finite():
        raise ValueError(f"Non-finite meter quantity rejected: {raw_value!r}")
    if dec < 0:
        raise ValueError(f"Negative meter quantity rejected: {raw_value!r}")
    return dec


def _format_fixed_point(dec: Decimal) -> str:
    if dec == 0:
        return "0"
    rendered = format(dec, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered or "0"


def quantize_dahlia_decimal(raw_value: int | float | str | Decimal) -> str:
    """Quantize a meter quantity to Stripe Dahlia canonical <= 15 significant digits.

    Eliminates IEEE-754 float tails (e.g. 0.30000000000000004 -> "0.3") using
    ROUND_HALF_UP and returns a fixed-point decimal string without exponent.
    """
    dec = _parse_raw_decimal(raw_value)
    if dec == 0:
        return "0"
    rounded = _DAHLIA_CTX.plus(dec)
    return _format_fixed_point(rounded)


def compute_idempotency_key(tenant_id: str, event_name: str, event_ref: str) -> str:
    """Compute deterministic 32-char SHA-256 idempotency key for a meter event."""
    if not tenant_id.strip() or not event_name.strip() or not event_ref.strip():
        raise ValueError("tenant_id, event_name, and event_ref must be non-empty")
    canonical = f"{tenant_id.strip()}\x1f{event_name.strip()}\x1f{event_ref.strip()}"
    return hashlib.sha256(canonical.encode()).hexdigest()[:32]


def prepare_meter_event(
    tenant_id: str,
    event_name: str,
    event_ref: str,
    raw_value: int | float | str | Decimal,
) -> QuantizedEvent:
    """Prepare a QuantizedEvent, marking invalid values as INVALID_VALUE_REJECTED."""
    identifier = compute_idempotency_key(tenant_id, event_name, event_ref)
    try:
        quantized = quantize_dahlia_decimal(raw_value)
    except ValueError as exc:
        return QuantizedEvent(
            identifier=identifier,
            tenant_id=tenant_id,
            event_name=event_name,
            raw_value=str(raw_value),
            quantized_value="0",
            status=OutboxStatus.INVALID_VALUE_REJECTED,
            reason=str(exc),
        )
    return QuantizedEvent(
        identifier=identifier,
        tenant_id=tenant_id,
        event_name=event_name,
        raw_value=str(raw_value),
        quantized_value=quantized,
        status=OutboxStatus.OUTBOX_READY,
        reason="",
    )
