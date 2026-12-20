from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_analyst_or_admin
from app.database.session import get_db
from app.models.event import Event
from app.models.user import User
from app.schemas.security import EventResponse

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", response_model=list[EventResponse])
def list_events(
    severity: str | None = None,
    host: str | None = None,
    source_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> list[Event]:
    """Query stored security events with optional filtering and pagination."""
    stmt = select(Event)
    if severity:
        stmt = stmt.where(Event.severity == severity)
    if host:
        stmt = stmt.where(Event.host == host)
    if source_type:
        stmt = stmt.where(Event.source_type == source_type)

    stmt = stmt.order_by(Event.timestamp.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/{event_id}", response_model=EventResponse)
def get_event(
    event_id: UUID,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Event:
    """Retrieve a single stored security event by ID."""
    event = db.get(Event, event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found.",
        )
    return event
