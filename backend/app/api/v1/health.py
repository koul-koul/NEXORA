from fastapi import APIRouter

router = APIRouter(tags=["Health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Return basic service health status for monitoring and local verification."""
    return {
        "status": "ok",
        "service": "nexora-backend",
        "version": "0.1.0",
    }
