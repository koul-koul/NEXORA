import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


def test_dashboard_served() -> None:
    with TestClient(app) as client:
        res = client.get("/dashboard")
    assert res.status_code == 200
    assert "NEXORA" in res.text
    assert "text/html" in res.headers["content-type"]
    assert "formatApiError" in res.text


def test_root_redirects_to_dashboard_and_docs_has_back_link() -> None:
    with TestClient(app) as client:
        root_res = client.get("/", follow_redirects=False)
        assert root_res.status_code in (302, 307)
        assert root_res.headers["location"] == "/dashboard"

        schema_res = client.get("/openapi.json")
        assert schema_res.status_code == 200
        assert "/dashboard" in schema_res.json()["info"]["description"]

        fav_res = client.get("/favicon.ico")
        assert fav_res.status_code == 204

        docs_res = client.get("/docs")
        assert docs_res.status_code == 200
        assert "/static/swagger-dark.css" in docs_res.text
        assert "Back to Dashboard" in docs_res.text

        css_res = client.get("/static/swagger-dark.css")
        assert css_res.status_code == 200

        paths = schema_res.json()["paths"]
        assert paths["/api/v1/health"]["get"]["tags"] == ["Health"]
        assert paths["/api/v1/auth/login"]["post"]["tags"] == ["Authentication"]
        assert paths["/api/v1/logs/ingest"]["post"]["tags"] == ["Log Ingestion"]
