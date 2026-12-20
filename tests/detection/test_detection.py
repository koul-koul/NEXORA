import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from detection.engine import DetectionEngine  # noqa: E402
from detection.parser import parse_log  # noqa: E402
from detection.trie import build_default_trie  # noqa: E402


def test_parse_ssh_and_firewall_and_http() -> None:
    ssh = parse_log(
        "Failed password for root from 203.0.113.10 port 51234 ssh2",
        host="web-01",
    )
    assert ssh["event_type"] == "failed_login"
    assert ssh["source_ip"] == "203.0.113.10"
    assert ssh["source_port"] == 51234
    assert ssh["username"] == "root"

    fw = parse_log("DENY TCP SRC=192.0.2.77 DST=10.0.0.5:22", host="fw-01")
    assert fw["source_type"] == "firewall"
    assert fw["action"] == "deny"
    assert fw["dest_port"] == 22

    http = parse_log(
        '198.51.100.42 - - "GET /api/v1/health HTTP/1.1" 200',
        host="app-01",
    )
    assert http["event_type"] == "http_request"
    assert http["status"] == "success"


def test_trie_pattern_matcher() -> None:
    trie = build_default_trie()
    hits = trie.search("Detected powershell -enc payload trying to read /etc/shadow")
    patterns = {h["pattern"] for h in hits}
    assert "powershell -enc" in patterns
    assert "/etc/shadow" in patterns


def test_detection_engine_end_to_end() -> None:
    engine = DetectionEngine()
    event, detections = engine.process_raw_log(
        "sudo: guest : user NOT in sudoers ; COMMAND=/bin/cat /etc/shadow",
        source_type="server",
        host="db-01",
    )
    assert event["severity"] == "critical"
    engines = {d["engine"] for d in detections}
    assert "rule" in engines
    assert "trie" in engines
