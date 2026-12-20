"""Event normalizer producing records matching shared/event_schema.json."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

VALID_SOURCE_TYPES = {
    "server",
    "firewall",
    "application",
    "auth",
    "network",
    "endpoint",
    "sample",
    "other",
}
VALID_ACTIONS = {"allow", "deny", "block", "login", "logout", "execute", "modify", "alert"}
VALID_STATUSES = {"success", "failure", "unknown"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def _to_iso(value: Any, fallback: datetime) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.replace(tzinfo=timezone.utc).isoformat()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return fallback.isoformat()


def _valid_port(value: Any) -> int | None:
    if value is None:
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def normalize_event(parsed: dict[str, Any]) -> dict[str, Any]:
    """Normalize a parsed log dict into the shared NEXORA event schema."""
    now = datetime.now(timezone.utc)
    source_type = str(parsed.get("source_type") or "other").lower()
    if source_type not in VALID_SOURCE_TYPES:
        source_type = "other"

    action = parsed.get("action")
    action_norm = str(action).lower() if action is not None else None
    if action_norm not in VALID_ACTIONS:
        action_norm = None

    status = parsed.get("status")
    status_norm = str(status).lower() if status is not None else None
    if status_norm not in VALID_STATUSES:
        status_norm = "unknown"

    severity = str(parsed.get("severity") or "low").lower()
    if severity not in VALID_SEVERITIES:
        severity = "low"

    return {
        "event_id": str(parsed.get("event_id") or f"evt_{uuid4().hex}"),
        "timestamp": _to_iso(parsed.get("timestamp"), now),
        "ingested_at": now.isoformat(),
        "source_type": source_type,
        "host": str(parsed.get("host") or "unknown-host"),
        "source_ip": parsed.get("source_ip"),
        "dest_ip": parsed.get("dest_ip"),
        "source_port": _valid_port(parsed.get("source_port")),
        "dest_port": _valid_port(parsed.get("dest_port")),
        "protocol": parsed.get("protocol"),
        "username": parsed.get("username"),
        "event_type": str(parsed.get("event_type") or "general_log"),
        "action": action_norm,
        "status": status_norm,
        "severity": severity,
        "raw_message": str(parsed.get("raw_message") or ""),
        "metadata": dict(parsed.get("metadata") or {}),
    }
