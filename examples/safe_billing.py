"""Example of Stripe Dahlia-compliant meter & webhook code."""

import logging

from meter_guard.quantizer import compute_idempotency_key, quantize_dahlia_decimal

try:
    import stripe
except ImportError:  # Allow standalone execution without stripe-python installed

    class _StubMeterEvent:
        @staticmethod
        def create(**kwargs: object) -> dict[str, object]:
            return {"status": "stubbed", **kwargs}

    class _StubBilling:
        MeterEvent = _StubMeterEvent

    class _StubStripe:
        billing = _StubBilling

    stripe = _StubStripe()  # type: ignore[assignment]

logger = logging.getLogger(__name__)


def record_usage(tenant_id: str, customer_id: str, request_id: str, units: float) -> dict[str, object]:
    identifier = compute_idempotency_key(tenant_id, "api_requests", request_id)
    value = quantize_dahlia_decimal(units)
    return stripe.billing.MeterEvent.create(
        identifier=identifier,
        event_name="api_requests",
        payload={"stripe_customer_id": customer_id, "value": value},
    )


def handle_webhook(request: object) -> dict[str, str]:
    try:
        return {"processed": str(request)}
    except Exception as exc:
        logger.exception("Webhook processing failed: %s", exc)
        raise


if __name__ == "__main__":
    print(record_usage("acme", "cus_123", "req_42", 0.1 + 0.2))
