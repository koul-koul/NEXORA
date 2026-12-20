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

from app.auth.security import (  # noqa: E402
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.database.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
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
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_password_hashing_and_jwt_roundtrip() -> None:
    pw_hash = hash_password("StrongPass123!")
    assert pw_hash != "StrongPass123!"
    assert verify_password("StrongPass123!", pw_hash) is True
    assert verify_password("WrongPass!", pw_hash) is False

    token = create_access_token(subject="user-123", role="admin")
    payload = decode_access_token(token)
    assert payload["sub"] == "user-123"
    assert payload["role"] == "admin"


def test_bootstrap_admin_login_and_rbac(client: TestClient) -> None:
    # 1. First user bootstraps as admin (even if payload asks for analyst).
    reg_admin = client.post(
        "/api/v1/auth/register",
        json={
            "username": "rootadmin",
            "email": "admin@nexora.local",
            "password": "AdminPassword123!",
            "role": "analyst",
        },
    )
    assert reg_admin.status_code == 201
    assert reg_admin.json()["role"] == "admin"

    # 2. Unauthenticated registration is now blocked.
    unauth_reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "intruder",
            "email": "intruder@nexora.local",
            "password": "Password123!",
        },
    )
    assert unauth_reg.status_code == 401

    # 3. Wrong password fails login.
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"username": "rootadmin", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    # 4. Valid admin login returns JWT.
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "rootadmin", "password": "AdminPassword123!"},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # 5. /me works with valid token and rejects missing/invalid token.
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"}).status_code
        == 401
    )
    me_res = client.get("/api/v1/auth/me", headers=admin_headers)
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "rootadmin"

    # 6. Admin creates an analyst account.
    reg_analyst = client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "username": "analyst1",
            "email": "analyst1@nexora.local",
            "password": "AnalystPassword123!",
            "role": "analyst",
        },
    )
    assert reg_analyst.status_code == 201
    assert reg_analyst.json()["role"] == "analyst"

    # 7. Duplicate username returns 409.
    dup = client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "username": "analyst1",
            "email": "other@nexora.local",
            "password": "AnalystPassword123!",
        },
    )
    assert dup.status_code == 409

    # 8. Analyst can log in and call /me, but is blocked (403) from admin-only routes.
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst1", "password": "AnalystPassword123!"},
    )
    assert analyst_login.status_code == 200
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}

    assert client.get("/api/v1/auth/me", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/auth/users", headers=analyst_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/auth/register",
            headers=analyst_headers,
            json={
                "username": "analyst2",
                "email": "analyst2@nexora.local",
                "password": "AnalystPassword123!",
            },
        ).status_code
        == 403
    )

    # 9. Admin can list both users.
    users_res = client.get("/api/v1/auth/users", headers=admin_headers)
    assert users_res.status_code == 200
    assert len(users_res.json()) == 2
