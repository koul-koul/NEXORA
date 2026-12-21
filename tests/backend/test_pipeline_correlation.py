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
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "username": "corradmin",
                    "email": "corradmin@nexora.local",
                    "password": "AdminPassword123!",
                },
            )
            assert reg.status_code == 201
            login = client.post(
                "/api/v1/auth/login",
                json={"username": "corradmin", "password": "AdminPassword123!"},
            )
            assert login.status_code == 200
            yield client, {"Authorization": f"Bearer {login.json()['access_token']}"}
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _ingest(client: TestClient, headers: dict[str, str], ip: str) -> dict:
    res = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_type": "server",
            "host": "web-01",
            "raw_message": f"Failed password for root from {ip} port 51234 ssh2",
        },
    )
    assert res.status_code == 202
    return res.json()


def test_correlation_groups_by_source_ip(
    auth_client: tuple[TestClient, dict[str, str]],
) -> None:
    """correlate_alerts wiring: same source IP reuses the incident,
    a different attacker IP opens a separate incident."""
    client, headers = auth_client

    first = _ingest(client, headers, "203.0.113.10")
    again = _ingest(client, headers, "203.0.113.10")
    other_attacker = _ingest(client, headers, "198.51.100.99")

    assert first["incident_id"] is not None
    assert again["incident_id"] == first["incident_id"]
    assert other_attacker["incident_id"] is not None
    assert other_attacker["incident_id"] != first["incident_id"]
