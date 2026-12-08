"""Immutable data models and SARIF v2.1.0 serializers for meter-guard."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Finding severity levels aligned with SARIF v2.1.0."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class OutboxStatus(StrEnum):
    """Outbox disposition status for a quantized Stripe meter event."""

    OUTBOX_READY = "outbox_ready"
    IDEMPOTENT_SKIP_REPLAY = "idempotent_skip_replay"
    INVALID_VALUE_REJECTED = "invalid_value_rejected"


class ParityVerdict(StrEnum):
    """Reconciliation verdict comparing local outbox vs. delivered Stripe webhooks."""

    EXACT_PARITY = "exact_parity"
    MISSING_IN_STRIPE = "missing_in_stripe"
    SILENT_WEBHOOK_DROP = "silent_webhook_drop"
    VALUE_MISMATCH = "value_mismatch"


@dataclass(frozen=True, slots=True)
class LintFinding:
    """Single static-analysis finding for meter precision, idempotency, or webhook risk."""

    rule_id: str
    severity: Severity
    filename: str
    line: int
    symbol: str
    message: str
    suggestion: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "filename": self.filename,
            "line": self.line,
            "symbol": self.symbol,
            "message": self.message,
            "suggestion": self.suggestion,
        }


@dataclass(frozen=True, slots=True)
class LintReport:
    """Aggregated static-analysis report with JSON and SARIF v2.1.0 serializers."""

    filename: str
    status: str
    findings: tuple[LintFinding, ...] = ()

    @property
    def high_or_critical_count(self) -> int:
        return sum(
            1
            for f in self.findings
            if f.severity in (Severity.HIGH, Severity.CRITICAL)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "status": self.status,
            "findings_count": len(self.findings),
            "high_or_critical_count": self.high_or_critical_count,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
        }
        results = [
            {
                "ruleId": f.rule_id,
                "level": level_map[f.severity],
                "message": {"text": f"{f.message} Suggestion: {f.suggestion}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.filename},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "meter-guard",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/skupriienko/meter-guard",
                        }
                    },
                    "results": results,
                }
            ],
        }


@dataclass(frozen=True, slots=True)
class QuantizedEvent:
    """Quantized Stripe Dahlia meter event ready for idempotent outbox persistence."""

    identifier: str
    tenant_id: str
    event_name: str
    raw_value: str
    quantized_value: str
    status: OutboxStatus
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "tenant_id": self.tenant_id,
            "event_name": self.event_name,
            "raw_value": self.raw_value,
            "quantized_value": self.quantized_value,
            "status": self.status.value,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ParityDiscrepancy:
    """Single reconciliation discrepancy between outbox and delivered webhooks."""

    identifier: str
    verdict: ParityVerdict
    outbox_value: str | None
    webhook_value: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "verdict": self.verdict.value,
            "outbox_value": self.outbox_value,
            "webhook_value": self.webhook_value,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ParityReport:
    """Reconciliation summary comparing meter outbox against delivered webhooks."""

    total_outbox: int
    total_webhooks: int
    exact_parity_count: int
    missing_in_stripe_count: int
    silent_webhook_drop_count: int
    value_mismatch_count: int
    discrepancies: tuple[ParityDiscrepancy, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_outbox": self.total_outbox,
            "total_webhooks": self.total_webhooks,
            "exact_parity_count": self.exact_parity_count,
            "missing_in_stripe_count": self.missing_in_stripe_count,
            "silent_webhook_drop_count": self.silent_webhook_drop_count,
            "value_mismatch_count": self.value_mismatch_count,
            "discrepancies": [d.to_dict() for d in self.discrepancies],
        }


@dataclass(frozen=True, slots=True)
class TelemetrySummary:
    """Aggregated outbox, webhook parity, and WORM chain integrity summary."""

    total_outbox_events: int
    total_webhooks_delivered: int
    idempotent_replays_prevented: int
    rejected_invalid_values: int
    worm_chain_valid: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_outbox_events": self.total_outbox_events,
            "total_webhooks_delivered": self.total_webhooks_delivered,
            "idempotent_replays_prevented": self.idempotent_replays_prevented,
            "rejected_invalid_values": self.rejected_invalid_values,
            "worm_chain_valid": self.worm_chain_valid,
        }
