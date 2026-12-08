"""Python AST and TypeScript/Go polyglot static linter for Stripe meter & webhook safety."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from meter_guard.models import LintFinding, LintReport, Severity

_HIDDEN_UNICODE_CHARS = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)

_TS_GO_METER_CALL_RE = re.compile(
    r"(meterEvents\.create|meter_events\.create|V1BillingMeterEvents\.Create|MeterEvent\.Create)",
)
_VALUE_FLOAT_RE = re.compile(r"\bvalue\s*:\s*(\d+\.\d+)\b|\"value\"\s*:\s*(\d+\.\d+)")
_VALUE_STR_RE = re.compile(r"(?:value|\"value\"|'value')\s*:\s*[\"']([0-9]+(?:\.[0-9]+)?)[\"']")
_SILENT_CATCH_RE = re.compile(
    r"catch\s*\([^)]*\)\s*\{[^}]*(?:status\s*\(\s*200\s*\)|received\s*:\s*true)[^}]*\}",
    re.DOTALL,
)


def _count_significant_digits(num_str: str) -> int:
    cleaned = num_str.strip().lstrip("+-")
    if "." in cleaned:
        int_part, frac_part = cleaned.split(".", 1)
        combined = int_part.lstrip("0") + frac_part
        if not int_part.lstrip("0"):
            combined = frac_part.lstrip("0")
        return len(combined.rstrip("0")) if combined.rstrip("0") else 1
    stripped = cleaned.lstrip("0").rstrip("0")
    return len(stripped) if stripped else 1


def _scan_hidden_unicode(code: str, filename: str) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        if any(ch in _HIDDEN_UNICODE_CHARS for ch in line):
            findings.append(
                LintFinding(
                    rule_id="SMG-HIDDEN-UNICODE",
                    severity=Severity.CRITICAL,
                    filename=filename,
                    line=lineno,
                    symbol="unicode",
                    message="Hidden bidirectional or zero-width Unicode character detected.",
                    suggestion="Remove invisible Unicode control characters from billing code.",
                )
            )
    return findings


def _get_call_name(node: ast.Call) -> str:
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_meter_create_call(call_name: str) -> bool:
    lower = call_name.lower()
    return lower.endswith(("meter_events.create", "meterevents.create", "meterevent.create"))


def _extract_payload_dict(node: ast.Call) -> ast.Dict | None:
    for kw in node.keywords:
        if kw.arg == "payload" and isinstance(kw.value, ast.Dict):
            return kw.value
    return None


def _has_identifier_kw(node: ast.Call) -> bool:
    return any(kw.arg == "identifier" for kw in node.keywords)


def _handler_swallows_error(handler: ast.ExceptHandler) -> bool:
    has_log_or_raise = False
    has_ok_return = False
    for stmt in ast.walk(handler):
        if isinstance(stmt, ast.Raise):
            has_log_or_raise = True
        elif isinstance(stmt, ast.Call):
            name = _get_call_name(stmt).lower()
            if any(tok in name for tok in ("log", "warn", "error", "exception", "capture")):
                has_log_or_raise = True
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            has_ok_return = True
    return has_ok_return and not has_log_or_raise


class _PythonMeterVisitor(ast.NodeVisitor):
    """AST visitor detecting Stripe meter precision, idempotency, and webhook drop risks."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings: list[LintFinding] = []

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _get_call_name(node)
        if _is_meter_create_call(call_name):
            self._check_meter_call(node, call_name)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if _handler_swallows_error(node):
            self.findings.append(
                LintFinding(
                    rule_id="SMG-SILENT-WEBHOOK-DROP",
                    severity=Severity.CRITICAL,
                    filename=self.filename,
                    line=node.lineno,
                    symbol="except",
                    message="Exception handler returns success without logging or re-raising.",
                    suggestion="Persist failed events to DLQ/outbox and return 5xx or re-raise.",
                )
            )
        self.generic_visit(node)

    def _check_meter_call(self, node: ast.Call, call_name: str) -> None:
        if not _has_identifier_kw(node):
            self.findings.append(
                LintFinding(
                    rule_id="SMG-MISSING-IDENTIFIER",
                    severity=Severity.HIGH,
                    filename=self.filename,
                    line=node.lineno,
                    symbol=call_name,
                    message="Stripe meter event creation is missing an idempotency 'identifier'.",
                    suggestion="Pass a deterministic SHA-256 'identifier' to prevent double billing.",
                )
            )
        payload = _extract_payload_dict(node)
        if payload is not None:
            self._check_payload_value(payload, call_name)

    def _check_payload_value(self, payload: ast.Dict, call_name: str) -> None:
        for key_node, val_node in zip(payload.keys, payload.values, strict=False):
            if not (isinstance(key_node, ast.Constant) and key_node.value == "value"):
                continue
            if isinstance(val_node, ast.Constant) and isinstance(val_node.value, float):
                self.findings.append(
                    LintFinding(
                        rule_id="SMG-FLOAT-VALUE",
                        severity=Severity.HIGH,
                        filename=self.filename,
                        line=val_node.lineno,
                        symbol=call_name,
                        message="IEEE-754 float literal passed to Stripe meter payload 'value'.",
                        suggestion="Use quantize_dahlia_decimal() to emit a canonical Decimal string.",
                    )
                )
            elif (
                isinstance(val_node, ast.Constant)
                and isinstance(val_node.value, str)
                and _count_significant_digits(val_node.value) > 15
            ):
                    self.findings.append(
                        LintFinding(
                            rule_id="SMG-PRECISION-OVERFLOW",
                            severity=Severity.HIGH,
                            filename=self.filename,
                            line=val_node.lineno,
                            symbol=call_name,
                            message="Meter 'value' exceeds Stripe Dahlia 15-significant-digit limit.",
                            suggestion="Quantize value to <= 15 significant digits with ROUND_HALF_UP.",
                        )
                    )


class StripeMeterLinter:
    """Polyglot static linter for Python, TypeScript/JavaScript, and Go Stripe meter code."""

    def lint_source(self, code: str, filename: str = "app.py") -> LintReport:
        findings = _scan_hidden_unicode(code, filename)
        suffix = Path(filename).suffix.lower()
        if suffix in {"", ".py"}:
            findings.extend(self._lint_python(code, filename))
        elif suffix in {".ts", ".tsx", ".js", ".jsx", ".go"}:
            findings.extend(self._lint_ts_or_go(code, filename))

        status = "FAIL" if findings else "PASS"
        return LintReport(filename=filename, status=status, findings=tuple(findings))

    def lint_file(self, path: Path | str) -> LintReport:
        target = Path(path)
        content = target.read_text(encoding="utf-8")
        return self.lint_source(content, filename=str(target))

    def _lint_python(self, code: str, filename: str) -> list[LintFinding]:
        try:
            tree = ast.parse(code, filename=filename)
        except SyntaxError as exc:
            return [
                LintFinding(
                    rule_id="SMG-SYNTAX-ERROR",
                    severity=Severity.HIGH,
                    filename=filename,
                    line=exc.lineno or 1,
                    symbol="syntax",
                    message=f"Python syntax error: {exc.msg}",
                    suggestion="Fix syntax errors before running Stripe meter AST checks.",
                )
            ]
        visitor = _PythonMeterVisitor(filename)
        visitor.visit(tree)
        return visitor.findings

    def _lint_ts_or_go(self, code: str, filename: str) -> list[LintFinding]:
        findings: list[LintFinding] = []
        if _TS_GO_METER_CALL_RE.search(code) and "identifier" not in code.lower():
            findings.append(
                LintFinding(
                    rule_id="SMG-MISSING-IDENTIFIER",
                    severity=Severity.HIGH,
                    filename=filename,
                    line=1,
                    symbol="meterEvents.create",
                    message="Stripe meter creation call is missing an 'identifier' idempotency key.",
                    suggestion="Include a deterministic 'identifier' field in the meter event payload.",
                )
            )
        for match in _VALUE_FLOAT_RE.finditer(code):
            line = code.count("\n", 0, match.start()) + 1
            findings.append(
                LintFinding(
                    rule_id="SMG-FLOAT-VALUE",
                    severity=Severity.HIGH,
                    filename=filename,
                    line=line,
                    symbol="value",
                    message="Float literal passed to Stripe meter 'value' instead of canonical string.",
                    suggestion="Quantize to <= 15 significant digits and pass as a decimal string.",
                )
            )
        for match in _VALUE_STR_RE.finditer(code):
            if _count_significant_digits(match.group(1)) > 15:
                line = code.count("\n", 0, match.start()) + 1
                findings.append(
                    LintFinding(
                        rule_id="SMG-PRECISION-OVERFLOW",
                        severity=Severity.HIGH,
                        filename=filename,
                        line=line,
                        symbol="value",
                        message="Meter 'value' exceeds Stripe Dahlia 15-significant-digit limit.",
                        suggestion="Quantize value to <= 15 significant digits before sending to Stripe.",
                    )
                )
        for match in _SILENT_CATCH_RE.finditer(code):
            line = code.count("\n", 0, match.start()) + 1
            findings.append(
                LintFinding(
                    rule_id="SMG-SILENT-WEBHOOK-DROP",
                    severity=Severity.CRITICAL,
                    filename=filename,
                    line=line,
                    symbol="catch",
                    message="Webhook catch block returns HTTP 200 without persisting or re-throwing.",
                    suggestion="Return HTTP 500 or write failed webhook payloads to a durable DLQ.",
                )
            )
        return findings
