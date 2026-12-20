import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analytics.anomaly import AnomalyDetector  # noqa: E402
from analytics.correlation import correlate_alerts  # noqa: E402
from analytics.features import extract_features  # noqa: E402
from analytics.graph import build_attack_graph  # noqa: E402
from detection.engine import DetectionEngine  # noqa: E402


def test_features_and_anomaly_scoring() -> None:
    detector = AnomalyDetector()
    benign = {
        "event_id": "evt_1",
        "raw_message": "Service started cleanly",
        "status": "success",
        "dest_port": 80,
        "source_ip": None,
    }
    suspicious = {
        "event_id": "evt_2",
        "raw_message": "Failed password powershell -enc /etc/shadow nc -e mimikatz from 203.0.113.10",
        "status": "failure",
        "dest_port": 22,
        "source_ip": "203.0.113.10",
    }
    assert len(extract_features(benign)) == 8
    benign_res = detector.score_event(benign)
    susp_res = detector.score_event(suspicious)
    assert benign_res["is_threat"] is False
    assert susp_res["is_threat"] is True
    assert susp_res["anomaly_score"] > benign_res["anomaly_score"]


def test_correlation_and_attack_graph() -> None:
    engine = DetectionEngine()
    e1, d1 = engine.process_raw_log(
        "Failed password for root from 203.0.113.10 port 51234 ssh2",
        host="web-01",
    )
    e2, d2 = engine.process_raw_log(
        "Failed password for admin from 203.0.113.10 port 51235 ssh2",
        host="web-01",
    )
    clusters = correlate_alerts([(e1, d1), (e2, d2)])
    assert len(clusters) == 1
    assert len(clusters[0]["events"]) == 2

    graph = build_attack_graph(clusters[0]["events"], clusters[0]["detections"])
    node_ids = {n["id"] for n in graph["nodes"]}
    assert "ip:203.0.113.10" in node_ids
    assert "host:web-01" in node_ids
    assert len(graph["edges"]) == 2
