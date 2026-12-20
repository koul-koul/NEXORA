"""Backend orchestration service coordinating log normalization, detection, and incidents.

Uses lightweight baseline rules so Member 3's API works end-to-end immediately.
Once Member 1 (`detection/`) and Member 2 (`analytics/`) implement their modules,
swap or delegate inside `analyze_event()` without changing any API routes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.incident import Incident
from app.schemas.security import LogIngestRequest

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class DetectionFinding:
    engine: str
    rule_id: str | None
    severity: str
    confidence: float
    summary: str
    event_type: str
    anomaly_score: float | None = None
    details: dict[str, Any] = field(default_factory=dict)


_BASELINE_SIGNATURES: list[tuple[str, re.Pattern[str], str, float, str, str]] = [
    (
        "RULE_SSH_BRUTE_FORCE",
        re.compile(r"failed password|authentication failure|invalid user", re.IGNORECASE),
        "high",
        0.85,
        "failed_login",
        "Suspicious authentication failure detected.",
    ),
    (
        "RULE_SQL_INJECTION",
        re.compile(r"(union\s+select|or\s+1\s*=\s*1|drop\s+table|'--)", re.IGNORECASE),
        "critical",
        0.93,
        "sql_injection",
        "Potential SQL injection payload detected.",
    ),
    (
        "RULE_PRIV_ESC",
        re.compile(r"(sudo:.*not in sudoers|privilege escalation|chmod\s+777|mimikatz)", re.IGNORECASE),
        "critical",
        0.90,
        "privilege_escalation",
        "Potential privilege escalation indicator detected.",
    ),
    (
        "TRIE_ENCODED_CMD",
        re.compile(r"(powershell.*-enc|base64\s+-d|/bin/bash\s+-i|nc\s+-e)", re.IGNORECASE),
        "high",
        0.88,
        "suspicious_execution",
        "Suspicious encoded or reverse-shell command pattern matched.",
    ),
    (
        "RULE_PORT_SCAN",
        re.compile(r"(port scan|nmap|syn flood|multiple dropped packets)", re.IGNORECASE),
        "medium",
        0.78,
        "port_scan",
        "Potential network reconnaissance or port scan detected.",
    ),
]


def _extract_source_ip(payload: LogIngestRequest) -> str | None:
    if payload.source_ip:
        return payload.source_ip
    match = _IP_PATTERN.search(payload.raw_message)
    return match.group(0) if match else None


def analyze_message(raw_message: str) -> list[DetectionFinding]:
    """Run baseline signature checks against a raw log message."""
    findings: list[DetectionFinding] = []
    for rule_id, pattern, severity, confidence, event_type, summary in _BASELINE_SIGNATURES:
        match = pattern.search(raw_message)
        if match:
            findings.append(
                DetectionFinding(
                    engine="trie" if rule_id.startswith("TRIE_") else "rule",
                    rule_id=rule_id,
                    severity=severity,
                    confidence=confidence,
                    summary=summary,
                    event_type=event_type,
                    details={"matched_text": match.group(0)},
                )
            )
    return findings


def _max_severity(severities: list[str]) -> str:
    if not severities:
        return "low"
    return max(severities, key=lambda sev: _SEVERITY_RANK.get(sev, 1))


def _update_graph_data(
    graph_data: dict[str, Any],
    event: Event,
    finding: DetectionFinding,
) -> dict[str, Any]:
    """Merge an event's source IP, host, and detection link into incident graph JSON."""
    nodes: dict[str, dict[str, Any]] = {
        str(n["id"]): dict(n) for n in graph_data.get("nodes", []) if isinstance(n, dict) and "id" in n
    }
    edges: list[dict[str, Any]] = [
        dict(e) for e in graph_data.get("edges", []) if isinstance(e, dict)
    ]

    host_node_id = f"host:{event.host}"
    nodes.setdefault(
        host_node_id,
        {"id": host_node_id, "label": event.host, "type": "host"},
    )

    if event.source_ip:
        ip_node_id = f"ip:{event.source_ip}"
        nodes.setdefault(
            ip_node_id,
            {"id": ip_node_id, "label": event.source_ip, "type": "source_ip"},
        )
        edges.append(
            {
                "source": ip_node_id,
                "target": host_node_id,
                "label": finding.event_type,
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "event_id": str(event.id),
            }
        )
    else:
        alert_node_id = f"rule:{finding.rule_id or finding.engine}"
        nodes.setdefault(
            alert_node_id,
            {"id": alert_node_id, "label": finding.rule_id or finding.engine, "type": "rule"},
        )
        edges.append(
            {
                "source": alert_node_id,
                "target": host_node_id,
                "label": finding.event_type,
                "severity": finding.severity,
                "event_id": str(event.id),
            }
        )

    return {"nodes": list(nodes.values()), "edges": edges}


def ingest_and_process_log(
    db: Session,
    payload: LogIngestRequest,
) -> tuple[Event, list[Alert], Incident | None]:
    """Persist an event, run baseline detection, and create/update alerts and incidents."""
    now = datetime.now(timezone.utc)
    findings = analyze_message(payload.raw_message)

    detected_event_type = payload.event_type or (
        findings[0].event_type if findings else "general_log"
    )
    detected_severity = payload.severity or _max_severity(
        [f.severity for f in findings]
    )

    event = Event(
        timestamp=payload.timestamp or now,
        ingested_at=now,
        source_type=payload.source_type,
        host=payload.host,
        source_ip=_extract_source_ip(payload),
        dest_ip=payload.dest_ip,
        source_port=payload.source_port,
        dest_port=payload.dest_port,
        protocol=payload.protocol,
        username=payload.username,
        event_type=detected_event_type,
        action=payload.action,
        status=payload.status,
        severity=detected_severity,
        raw_message=payload.raw_message,
        event_metadata=payload.metadata,
    )
    db.add(event)
    db.flush()  # Populate event.id before creating linked alerts.

    alerts: list[Alert] = []
    incident: Incident | None = None

    if findings:
        incident_title = f"{detected_event_type.replace('_', ' ').title()} on {event.host}"
        incident = db.scalar(
            select(Incident)
            .where(Incident.title == incident_title, Incident.status == "open")
            .order_by(Incident.created_at.desc())
        )
        if incident is None:
            incident = Incident(
                title=incident_title,
                severity=detected_severity,
                status="open",
                graph_data={"nodes": [], "edges": []},
            )
            db.add(incident)
            db.flush()
        elif _SEVERITY_RANK.get(detected_severity, 1) > _SEVERITY_RANK.get(incident.severity, 1):
            incident.severity = detected_severity

        updated_graph = dict(incident.graph_data or {"nodes": [], "edges": []})
        for finding in findings:
            updated_graph = _update_graph_data(updated_graph, event, finding)
            alert = Alert(
                event_id=event.id,
                incident_id=incident.id,
                engine=finding.engine,
                rule_id=finding.rule_id,
                anomaly_score=finding.anomaly_score,
                severity=finding.severity,
                confidence=finding.confidence,
                status="open",
                summary=finding.summary,
                details=finding.details,
            )
            db.add(alert)
            alerts.append(alert)

        incident.graph_data = updated_graph

    db.commit()
    db.refresh(event)
    for alert in alerts:
        db.refresh(alert)
    if incident is not None:
        db.refresh(incident)

    return event, alerts, incident
