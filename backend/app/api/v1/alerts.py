from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_analyst_or_admin
from app.database.session import get_db
from app.models.alert import Alert
from app.models.user import User
from app.schemas.security import AlertResponse, AlertStatusUpdate

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=list[AlertResponse])
def list_alerts(
    severity: str | None = None,
    alert_status: str | None = Query(default=None, alias="status"),
    engine: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> list[Alert]:
    """Query generated threat alerts with optional filtering and pagination."""
    stmt = select(Alert)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if alert_status:
        stmt = stmt.where(Alert.status == alert_status)
    if engine:
        stmt = stmt.where(Alert.engine == engine)

    stmt = stmt.order_by(Alert.created_at.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/{alert_id}", response_model=AlertResponse)
def get_alert(
    alert_id: UUID,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Alert:
    """Retrieve a single alert by ID."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    return alert


@router.patch("/{alert_id}", response_model=AlertResponse)
def update_alert_status(
    alert_id: UUID,
    payload: AlertStatusUpdate,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Alert:
    """Update an alert's triage status (open, investigating, resolved, false_positive)."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    return alert
