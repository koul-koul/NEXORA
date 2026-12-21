"""Backend orchestration service coordinating Detection (M1), Analytics (M2), and DB (M3)."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analytics.anomaly import AnomalyDetector  # noqa: E402
from analytics.correlation import correlate_alerts  # noqa: E402
from analytics.graph import merge_attack_graph  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Event  # noqa: E402
from app.models.incident import Incident  # noqa: E402
from app.schemas.security import LogIngestRequest  # noqa: E402
from detection.engine import DetectionEngine  # noqa: E402

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_detection_engine = DetectionEngine()
_anomaly_detector = AnomalyDetector()


def _max_severity(severities: list[str]) -> str:
    if not severities:
        return "low"
    return max(severities, key=lambda sev: _SEVERITY_RANK.get(sev, 1))


def ingest_and_process_log(
    db: Session,
    payload: LogIngestRequest,
) -> tuple[Event, list[Alert], Incident | None]:
    """Run M1 detection + M2 anomaly & graph analytics and persist Event, Alerts, Incident."""
    now = datetime.now(timezone.utc)
    overrides: dict[str, Any] = {
        "source_ip": payload.source_ip,
        "dest_ip": payload.dest_ip,
        "source_port": payload.source_port,
        "dest_port": payload.dest_port,
        "protocol": payload.protocol,
        "username": payload.username,
        "event_type": payload.event_type,
        "action": payload.action,
        "status": payload.status,
        "severity": payload.severity,
        "metadata": payload.metadata,
    }

    # Member 1: parse, normalize, evaluate regex rules + Trie patterns.
    normalized, detections = _detection_engine.process_raw_log(
        payload.raw_message,
        source_type=payload.source_type,
        host=payload.host,
        overrides=overrides,
    )

    # Member 2: anomaly scoring.
    anomaly_hit = _anomaly_detector.score_event(normalized)
    if anomaly_hit["is_threat"]:
        detections.append(anomaly_hit)

    final_severity = payload.severity or _max_severity(
        [str(normalized.get("severity") or "low")]
        + [str(d.get("severity") or "low") for d in detections]
    )

    event = Event(
        timestamp=payload.timestamp or now,
        ingested_at=now,
        source_type=str(normalized["source_type"]),
        host=str(normalized["host"]),
        source_ip=normalized.get("source_ip"),
        dest_ip=normalized.get("dest_ip"),
        source_port=normalized.get("source_port"),
        dest_port=normalized.get("dest_port"),
        protocol=normalized.get("protocol"),
        username=normalized.get("username"),
        event_type=str(normalized["event_type"]),
        action=normalized.get("action"),
        status=normalized.get("status"),
        severity=final_severity,
        raw_message=str(normalized["raw_message"]),
        event_metadata=dict(normalized.get("metadata") or {}),
    )
    db.add(event)
    db.flush()

    alerts: list[Alert] = []
    incident: Incident | None = None

    # Member 2: correlate threat detections into an incident cluster. Events
    # from the same source IP + host reuse one open incident; a different
    # source IP starts a separate incident instead of being merged blindly.
    clusters = correlate_alerts(
        [
            (
                {
                    "event_id": str(event.id),
                    "host": event.host,
                    "source_ip": event.source_ip,
                    "event_type": event.event_type,
                },
                detections,
            )
        ]
    )

    if clusters:
        cluster = clusters[0]
        incident_title = str(cluster["title"])
        if cluster.get("source_ip"):
            incident_title = f"{incident_title} from {cluster['source_ip']}"
        incident = db.scalar(
            select(Incident)
            .where(Incident.title == incident_title, Incident.status == "open")
            .order_by(Incident.created_at.desc())
        )
        if incident is None:
            incident = Incident(
                title=incident_title,
                severity=final_severity,
                status="open",
                graph_data={"nodes": [], "edges": []},
            )
            db.add(incident)
            db.flush()
        elif _SEVERITY_RANK.get(final_severity, 1) > _SEVERITY_RANK.get(incident.severity, 1):
            incident.severity = final_severity

        event_dict = {
            "event_id": str(event.id),
            "host": event.host,
            "source_ip": event.source_ip,
            "event_type": event.event_type,
        }
        updated_graph = dict(incident.graph_data or {"nodes": [], "edges": []})

        for det in detections:
            det_with_event = {**det, "event_id": str(event.id)}
            updated_graph = merge_attack_graph(updated_graph, event_dict, det_with_event)
            alert = Alert(
                event_id=event.id,
                incident_id=incident.id,
                engine=str(det.get("engine") or "rule"),
                rule_id=det.get("rule_id"),
                anomaly_score=det.get("anomaly_score"),
                severity=str(det.get("severity") or "medium"),
                confidence=float(det.get("confidence") or 0.0),
                status="open",
                summary=str(det.get("summary") or ""),
                details=dict(det.get("details") or {}),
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
