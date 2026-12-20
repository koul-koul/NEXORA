from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.auth.dependencies import require_analyst_or_admin
from app.database.session import get_db
from app.models.user import User
from app.schemas.security import LogIngestRequest, LogIngestResponse
from app.services.pipeline import ingest_and_process_log

router = APIRouter(prefix="/logs", tags=["Log Ingestion"])


@router.post(
    "/ingest",
    response_model=LogIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_log(
    payload: LogIngestRequest,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> LogIngestResponse:
    """Persist an incoming log event, run baseline detection, and create alerts/incidents."""
    event, alerts, incident = ingest_and_process_log(db, payload)
    return LogIngestResponse(
        status="accepted",
        event=event,  # type: ignore[arg-type]
        alerts=alerts,  # type: ignore[arg-type]
        incident_id=incident.id if incident is not None else None,
    )
