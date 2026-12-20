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
def auth_client() -> Generator[tuple[TestClient, dict[str, str]], None, None]:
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
            client.post(
                "/api/v1/auth/register",
                json={
                    "username": "secadmin",
                    "email": "secadmin@nexora.local",
                    "password": "AdminPassword123!",
                },
            )
            login = client.post(
                "/api/v1/auth/login",
                json={"username": "secadmin", "password": "AdminPassword123!"},
            )
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
            yield client, headers
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_explain_incident_local_fallback(
    auth_client: tuple[TestClient, dict[str, str]],
) -> None:
    client, headers = auth_client

    ingest = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_type": "application",
            "host": "api-01",
            "raw_message": "GET /users?id=1' UNION SELECT password FROM users -- from 198.51.100.42",
        },
    )
    assert ingest.status_code == 202
    incident_id = ingest.json()["incident_id"]
    assert incident_id is not None

    explain = client.post(f"/api/v1/incidents/{incident_id}/explain", headers=headers)
    assert explain.status_code == 200
    body = explain.json()
    assert body["incident_id"] == incident_id
    assert body["source"] == "local_fallback"
    assert "RULE_SQL_INJECTION" in body["ai_summary"]
    assert "198.51.100.42" in body["ai_summary"]

    # Confirm summary was persisted on the incident record.
    inc = client.get(f"/api/v1/incidents/{incident_id}", headers=headers)
    assert inc.status_code == 200
    assert inc.json()["ai_summary"] == body["ai_summary"]
