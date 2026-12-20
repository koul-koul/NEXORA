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
