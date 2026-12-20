import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


def test_health_check() -> None:
    with TestClient(app) as client:
        res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "nexora-backend"


def test_login_stub() -> None:
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/auth/login",
            json={"username": "analyst", "password": "secret"},
        )
    assert res.status_code == 200
    body = res.json()
    assert body["token_type"] == "bearer"
    assert body["role"] == "analyst"
    assert body["is_stub"] is True


def test_log_ingest_stub() -> None:
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/logs/ingest",
            json={
                "source_type": "server",
                "host": "web-01",
                "raw_message": "Failed password for root from 203.0.113.10 port 51234 ssh2",
            },
        )
    assert res.status_code == 202
    body = res.json()
    assert body["status"] == "accepted"
    assert body["event_id"].startswith("evt_")
    assert body["is_stub"] is True
