from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1 import alerts, auth, events, health, incidents, logs
from app.database.config import get_settings

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_FILE = REPO_ROOT / "frontend" / "dashboard.html"
STATIC_DIR = Path(__file__).resolve().parent / "static"

settings = get_settings()

app = FastAPI(
    title="NEXORA Backend API",
    description=(
        "AI-based cybersecurity defense system backend.\n\n"
        "Use the button at the top right (or **[← Back to NEXORA Dashboard](/dashboard)**) "
        "to return to the live SOC console."
    ),
    version="0.5.0",
    docs_url=None,
    redoc_url="/redoc",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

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


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    """Redirect the root URL straight to the NEXORA SOC dashboard."""
    return RedirectResponse(url="/dashboard")


@app.get("/docs", include_in_schema=False)
def custom_swagger_ui() -> HTMLResponse:
    """Serve a dark-themed Swagger UI with a sticky Back to Dashboard bar."""
    swagger = get_swagger_ui_html(
        openapi_url=app.openapi_url or "/openapi.json",
        title="NEXORA — API Documentation",
        swagger_css_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css",
        swagger_ui_parameters={"docExpansion": "list", "defaultModelsExpandDepth": -1},
    )
    html = swagger.body.decode("utf-8")
    topbar = (
        '<div class="nx-topbar">'
        '<div class="nx-brand"><span class="nx-dot"></span>NEXORA '
        '<span style="font-weight:400;color:#94a3b8;font-size:0.86rem;">API Reference</span></div>'
        '<a class="nx-back-btn" href="/dashboard">&#8592; Back to Dashboard</a>'
        "</div>"
    )
    html = html.replace(
        "</head>",
        '<link rel="stylesheet" href="/static/swagger-dark.css" />\n</head>',
        1,
    )
    html = html.replace("<body>", f"<body>\n{topbar}", 1)
    return HTMLResponse(content=html)


@app.get("/api/info")
def api_info() -> dict[str, str]:
    return {
        "name": "NEXORA Backend API",
        "version": "0.5.0",
        "dashboard": "/dashboard",
        "docs": "/docs",
        "health": f"{API_V1_PREFIX}/health",
    }


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    """Avoid noisy 404 favicon logs in browser requests."""
    return Response(status_code=204)


@app.get("/dashboard", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the zero-install NEXORA cybersecurity defense dashboard."""
    return FileResponse(DASHBOARD_FILE)
