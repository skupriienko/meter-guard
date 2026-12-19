"""Example of risky Stripe meter & webhook code flagged by meter-guard."""

try:
    import stripe
except ImportError:  # Allow standalone execution without stripe-python installed

    class _StubMeterEvent:
        @staticmethod
        def create(**kwargs: object) -> None:
            return None

    class _StubBilling:
        MeterEvent = _StubMeterEvent

    class _StubStripe:
        billing = _StubBilling

    stripe = _StubStripe()  # type: ignore[assignment]


def record_usage(customer_id: str) -> None:
    stripe.billing.MeterEvent.create(
        event_name="api_requests",
        payload={"stripe_customer_id": customer_id, "value": 0.3},
    )


def handle_webhook(request: object) -> dict[str, str]:
    try:
        return {"processed": str(request)}
    except Exception:
        return {"status": "ok"}


if __name__ == "__main__":
    record_usage("cus_123")
    print(handle_webhook({"id": "evt_1"}))
