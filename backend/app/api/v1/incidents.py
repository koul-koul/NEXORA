from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_analyst_or_admin
from app.database.session import get_db
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.user import User
from app.schemas.security import (
    IncidentExplainResponse,
    IncidentGraphResponse,
    IncidentResponse,
    IncidentUpdate,
)
from app.services.ai_explainer import generate_incident_explanation

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentResponse])
def list_incidents(
    severity: str | None = None,
    incident_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> list[Incident]:
    """List correlated security incidents with optional filtering."""
    stmt = select(Incident)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if incident_status:
        stmt = stmt.where(Incident.status == incident_status)

    stmt = stmt.order_by(Incident.updated_at.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: UUID,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Incident:
    """Retrieve a single incident by ID."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident


@router.get("/{incident_id}/graph", response_model=IncidentGraphResponse)
def get_incident_graph(
    incident_id: UUID,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> IncidentGraphResponse:
    """Return attack-graph nodes and edges for visualization (D3.js / Cytoscape.js)."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    graph = incident.graph_data or {}
    return IncidentGraphResponse(
        incident_id=incident.id,
        title=incident.title,
        severity=incident.severity,
        nodes=list(graph.get("nodes", [])),
        edges=list(graph.get("edges", [])),
    )


@router.patch("/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: UUID,
    payload: IncidentUpdate,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Incident:
    """Update incident status, severity, or assigned analyst."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    if payload.status is not None:
        incident.status = payload.status
    if payload.severity is not None:
        incident.severity = payload.severity
    if payload.assigned_to is not None:
        assignee = db.get(User, payload.assigned_to)
        if assignee is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Assigned user not found.",
            )
        incident.assigned_to = payload.assigned_to

    db.commit()
    db.refresh(incident)
    return incident


@router.post("/{incident_id}/explain", response_model=IncidentExplainResponse)
def explain_incident(
    incident_id: UUID,
    _current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> IncidentExplainResponse:
    """Generate and persist an analyst explanation / incident report summary.

    Uses an external LLM if `LLM_PROVIDER` and `LLM_API_KEY` are set in `.env`;
    otherwise returns a deterministic local report so demos work offline.
    """
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    alerts = list(
        db.scalars(
            select(Alert)
            .where(Alert.incident_id == incident.id)
            .order_by(Alert.created_at.asc())
        ).all()
    )
    summary, source = generate_incident_explanation(incident, alerts)
    incident.ai_summary = summary
    db.commit()
    db.refresh(incident)

    return IncidentExplainResponse(
        incident_id=incident.id,
        ai_summary=summary,
        source=source,  # type: ignore[arg-type]
    )
