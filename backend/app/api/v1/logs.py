from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, status
from pydantic import BaseModel, Field

router = APIRouter(prefix="/logs", tags=["logs"])

SourceType = Literal[
    "server",
    "firewall",
    "application",
    "auth",
    "network",
    "endpoint",
    "sample",
    "other",
]


class LogIngestRequest(BaseModel):
    source_type: SourceType = "server"
    host: str = Field(..., min_length=1, examples=["web-01"])
    raw_message: str = Field(
        ...,
        min_length=1,
        examples=["Failed password for root from 203.0.113.10 port 51234 ssh2"],
    )
    timestamp: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LogIngestResponse(BaseModel):
    status: str = "accepted"
    event_id: str
    received_at: datetime
    message: str
    is_stub: bool = True


@router.post(
    "/ingest",
    response_model=LogIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_log_stub(payload: LogIngestRequest) -> LogIngestResponse:
    """Stub log ingestion endpoint for early team integration.

    Replaced in the integration phase with:
    1. Parsing & normalization (Member 1: detection/)
    2. Rule, trie, and anomaly detection (Members 1 & 2)
    3. Correlation & attack graph updates (Member 2: analytics/)
    4. PostgreSQL persistence (Member 3: backend/app/database/)
    """
    return LogIngestResponse(
        event_id=f"evt_{uuid4().hex}",
        received_at=datetime.now(timezone.utc),
        message=f"Log from host '{payload.host}' received by stub ingestion endpoint.",
        is_stub=True,
    )
