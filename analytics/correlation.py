"""Event correlation engine grouping related suspicious detections."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def correlate_alerts(
    events_with_detections: list[tuple[dict[str, Any], list[dict[str, Any]]]],
) -> list[dict[str, Any]]:
    """Group suspicious events into correlated incident clusters.

    Clusters share a common `(source_ip, host)` pair when `source_ip` is known,
    or `(event_type, host)` otherwise.
    """
    clusters: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"title": "", "host": "", "source_ip": None, "events": [], "detections": []}
    )

    for event, detections in events_with_detections:
        threat_hits = [d for d in detections if d.get("is_threat")]
        if not threat_hits:
            continue

        host = str(event.get("host") or "unknown-host")
        source_ip = event.get("source_ip")
        event_type = str(event.get("event_type") or threat_hits[0].get("event_type") or "suspicious_activity")

        key = (str(source_ip), host) if source_ip else (event_type, host)
        cluster = clusters[key]
        if not cluster["title"]:
            label = event_type.replace("_", " ").title()
            cluster["title"] = f"{label} on {host}"
            cluster["host"] = host
            cluster["source_ip"] = source_ip

        cluster["events"].append(event)
        cluster["detections"].extend(threat_hits)

    return list(clusters.values())
