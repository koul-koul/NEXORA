"""Attack-graph builder (pure-Python dicts by default).

If NetworkX is installed separately it is used to assemble the graph;
NetworkX is an optional dependency and is not in
``backend/requirements.txt``.
"""

from __future__ import annotations

from typing import Any

try:
    import networkx as nx  # type: ignore[import-not-found]

    _HAS_NETWORKX = True
except ImportError:
    nx = None
    _HAS_NETWORKX = False


def build_attack_graph(
    events: list[dict[str, Any]],
    detections: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate attack-graph JSON `{ 'nodes': [...], 'edges': [...] }` for visualization clients."""
    events_by_id = {str(e.get("event_id")): e for e in events if e.get("event_id")}

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    for det in detections:
        if not det.get("is_threat"):
            continue
        event = events_by_id.get(str(det.get("event_id")), {})
        host = str(event.get("host") or "unknown-host")
        source_ip = event.get("source_ip")
        event_type = str(det.get("event_type") or event.get("event_type") or "threat")

        host_id = f"host:{host}"
        nodes.setdefault(host_id, {"id": host_id, "label": host, "type": "host"})

        if source_ip:
            src_id = f"ip:{source_ip}"
            nodes.setdefault(src_id, {"id": src_id, "label": str(source_ip), "type": "source_ip"})
        else:
            rule_label = str(det.get("rule_id") or det.get("engine") or "anomaly")
            src_id = f"rule:{rule_label}"
            nodes.setdefault(src_id, {"id": src_id, "label": rule_label, "type": "rule"})

        edges.append(
            {
                "source": src_id,
                "target": host_id,
                "label": event_type,
                "rule_id": det.get("rule_id"),
                "severity": det.get("severity", "medium"),
                "event_id": str(det.get("event_id") or ""),
            }
        )

    if _HAS_NETWORKX:
        graph = nx.DiGraph()
        for node_id, attrs in nodes.items():
            graph.add_node(node_id, **attrs)
        for edge in edges:
            graph.add_edge(edge["source"], edge["target"], **edge)
        return {
            "nodes": [{"id": nid, **data} for nid, data in graph.nodes(data=True)],
            "edges": [dict(data) for _, _, data in graph.edges(data=True)],
        }

    return {"nodes": list(nodes.values()), "edges": edges}


def merge_attack_graph(
    existing_graph: dict[str, Any] | None,
    event_dict: dict[str, Any],
    detection_dict: dict[str, Any],
) -> dict[str, Any]:
    """Incrementally append one event/detection edge into an existing incident graph."""
    current = existing_graph or {"nodes": [], "edges": []}
    addition = build_attack_graph([event_dict], [detection_dict])

    nodes: dict[str, dict[str, Any]] = {
        str(n["id"]): dict(n) for n in current.get("nodes", []) if isinstance(n, dict) and "id" in n
    }
    for node in addition["nodes"]:
        nodes.setdefault(str(node["id"]), node)

    edges = [dict(e) for e in current.get("edges", []) if isinstance(e, dict)]
    edges.extend(addition["edges"])
    return {"nodes": list(nodes.values()), "edges": edges}
