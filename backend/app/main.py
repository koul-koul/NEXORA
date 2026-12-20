from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.api.v1 import alerts, auth, events, health, incidents, logs
from app.database.config import get_settings

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_FILE = REPO_ROOT / "frontend" / "dashboard.html"

settings = get_settings()

app = FastAPI(
    title="NEXORA Backend API",
    description="AI-based cybersecurity defense system backend (Member 3).",
    version="0.4.0",
)

allowed_origins = [
    origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_V1_PREFIX = "/api/v1"
app.include_router(health.router, prefix=API_V1_PREFIX)
app.include_router(auth.router, prefix=API_V1_PREFIX)
app.include_router(logs.router, prefix=API_V1_PREFIX)
app.include_router(events.router, prefix=API_V1_PREFIX)
app.include_router(alerts.router, prefix=API_V1_PREFIX)
app.include_router(incidents.router, prefix=API_V1_PREFIX)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "name": "NEXORA Backend API",
        "version": "0.4.0",
        "dashboard": "/dashboard",
        "docs": "/docs",
        "health": f"{API_V1_PREFIX}/health",
    }


@app.get("/dashboard", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the zero-install NEXORA cybersecurity defense dashboard."""
    return FileResponse(DASHBOARD_FILE)
