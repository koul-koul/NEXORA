"""Configurable rule-based threat detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: str
    confidence: float
    event_type: str
    summary: str


DEFAULT_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="RULE_SSH_BRUTE_FORCE",
        pattern=re.compile(r"failed password|authentication failure|invalid user", re.IGNORECASE),
        severity="high",
        confidence=0.85,
        event_type="failed_login",
        summary="Suspicious authentication failure detected.",
    ),
    DetectionRule(
        rule_id="RULE_SQL_INJECTION",
        pattern=re.compile(r"(union\s+select|or\s+1\s*=\s*1|drop\s+table|'--)", re.IGNORECASE),
        severity="critical",
        confidence=0.93,
        event_type="sql_injection",
        summary="Potential SQL injection payload detected.",
    ),
    DetectionRule(
        rule_id="RULE_PRIV_ESC",
        pattern=re.compile(r"(sudo:.*not in sudoers|privilege escalation|chmod\s+777)", re.IGNORECASE),
        severity="critical",
        confidence=0.90,
        event_type="privilege_escalation",
        summary="Potential privilege escalation indicator detected.",
    ),
    DetectionRule(
        rule_id="RULE_PORT_SCAN",
        pattern=re.compile(r"(port scan|nmap|syn flood|multiple dropped packets)", re.IGNORECASE),
        severity="medium",
        confidence=0.78,
        event_type="port_scan",
        summary="Potential network reconnaissance or port scan detected.",
    ),
    DetectionRule(
        rule_id="RULE_FW_DENY_SENSITIVE",
        pattern=re.compile(r"(deny|drop|block).*(?:22|23|445|3389|1433|5432)\b", re.IGNORECASE),
        severity="medium",
        confidence=0.75,
        event_type="blocked_sensitive_port",
        summary="Blocked connection attempt targeting a sensitive service port.",
    ),
]


def evaluate_rules(
    event: dict[str, Any],
    rules: list[DetectionRule] | None = None,
) -> list[dict[str, Any]]:
    """Run all configured regex rules against a normalized event."""
    raw_message = str(event.get("raw_message") or "")
    active_rules = rules if rules is not None else DEFAULT_RULES
    results: list[dict[str, Any]] = []

    for rule in active_rules:
        match = rule.pattern.search(raw_message)
        if match:
            results.append(
                {
                    "engine": "rule",
                    "rule_id": rule.rule_id,
                    "is_threat": True,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "event_type": rule.event_type,
                    "summary": rule.summary,
                    "matched_patterns": [match.group(0)],
                    "details": {"matched_text": match.group(0)},
                }
            )
    return results
