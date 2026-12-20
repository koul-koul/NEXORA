import sys
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def auth_client() -> Generator[tuple[TestClient, dict[str, str], str], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "username": "secadmin",
                    "email": "secadmin@nexora.local",
                    "password": "AdminPassword123!",
                },
            )
            assert reg.status_code == 201
            user_id = reg.json()["id"]

            login = client.post(
                "/api/v1/auth/login",
                json={"username": "secadmin", "password": "AdminPassword123!"},
            )
            assert login.status_code == 200
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
            yield client, headers, user_id
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_core_apis_require_authentication(
    auth_client: tuple[TestClient, dict[str, str], str],
) -> None:
    client, _headers, _user_id = auth_client
    assert (
        client.post(
            "/api/v1/logs/ingest",
            json={"source_type": "server", "host": "web-01", "raw_message": "ok"},
        ).status_code
        == 401
    )
    assert client.get("/api/v1/events").status_code == 401
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/incidents").status_code == 401


def test_ingest_detection_and_triage_workflow(
    auth_client: tuple[TestClient, dict[str, str], str],
) -> None:
    client, headers, user_id = auth_client

    # 1. Benign log creates an event with no alerts or incident.
    benign = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_type": "application",
            "host": "app-01",
            "raw_message": "User health check completed successfully",
        },
    )
    assert benign.status_code == 202
    assert benign.json()["alerts"] == []
    assert benign.json()["incident_id"] is None

    # 2. Suspicious SSH brute-force log creates event + alert + incident + graph edge.
    ssh = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_type": "server",
            "host": "web-01",
            "raw_message": "Failed password for root from 203.0.113.10 port 51234 ssh2",
        },
    )
    assert ssh.status_code == 202
    ssh_body = ssh.json()
    assert ssh_body["event"]["source_ip"] == "203.0.113.10"
    assert len(ssh_body["alerts"]) == 1
    assert ssh_body["alerts"][0]["rule_id"] == "RULE_SSH_BRUTE_FORCE"
    incident_id = ssh_body["incident_id"]
    alert_id = ssh_body["alerts"][0]["id"]
    assert incident_id is not None

    # 3. Second SSH failure on same host reuses the open incident and appends graph edge.
    ssh2 = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_type": "server",
            "host": "web-01",
            "raw_message": "Failed password for admin from 203.0.113.10 port 51235 ssh2",
        },
    )
    assert ssh2.status_code == 202
    assert ssh2.json()["incident_id"] == incident_id

    # 4. Query events & alerts with filters.
    events_res = client.get("/api/v1/events?host=web-01", headers=headers)
    assert events_res.status_code == 200
    assert len(events_res.json()) == 2

    alerts_res = client.get("/api/v1/alerts?severity=high", headers=headers)
    assert alerts_res.status_code == 200
    assert len(alerts_res.json()) == 2

    # 5. Fetch attack graph for incident.
    graph_res = client.get(f"/api/v1/incidents/{incident_id}/graph", headers=headers)
    assert graph_res.status_code == 200
    graph = graph_res.json()
    assert len(graph["nodes"]) == 2  # ip:203.0.113.10 and host:web-01
    assert len(graph["edges"]) == 2

    # 6. Triage alert status and assign/contain incident.
    patch_alert = client.patch(
        f"/api/v1/alerts/{alert_id}",
        headers=headers,
        json={"status": "investigating"},
    )
    assert patch_alert.status_code == 200
    assert patch_alert.json()["status"] == "investigating"

    patch_inc = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=headers,
        json={"status": "contained", "assigned_to": user_id},
    )
    assert patch_inc.status_code == 200
    assert patch_inc.json()["status"] == "contained"
    assert patch_inc.json()["assigned_to"] == user_id
