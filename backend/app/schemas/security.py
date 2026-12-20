from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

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
SeverityLevel = Literal["low", "medium", "high", "critical"]
EventAction = Literal["allow", "deny", "block", "login", "logout", "execute", "modify", "alert"]
EventStatus = Literal["success", "failure", "unknown"]
DetectionEngine = Literal["rule", "trie", "anomaly", "correlation"]
AlertStatus = Literal["open", "investigating", "resolved", "false_positive"]
IncidentStatus = Literal["open", "contained", "resolved"]


class LogIngestRequest(BaseModel):
    source_type: SourceType = "server"
    host: str = Field(..., min_length=1, max_length=255, examples=["web-01"])
    raw_message: str = Field(
        ...,
        min_length=1,
        examples=["Failed password for root from 203.0.113.10 port 51234 ssh2"],
    )
    timestamp: datetime | None = None
    source_ip: str | None = Field(default=None, max_length=64)
    dest_ip: str | None = Field(default=None, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    dest_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    username: str | None = Field(default=None, max_length=128)
    event_type: str | None = Field(default=None, max_length=128)
    action: EventAction | None = None
    status: EventStatus | None = None
    severity: SeverityLevel | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class EventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: UUID
    timestamp: datetime
    ingested_at: datetime
    source_type: str
    host: str
    source_ip: str | None
    dest_ip: str | None
    source_port: int | None
    dest_port: int | None
    protocol: str | None
    username: str | None
    event_type: str
    action: str | None
    status: str | None
    severity: str
    raw_message: str
    metadata: dict[str, Any] = Field(alias="event_metadata")


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    event_id: UUID
    incident_id: UUID | None
    engine: str
    rule_id: str | None
    anomaly_score: float | None
    severity: str
    confidence: float
    status: str
    summary: str
    details: dict[str, Any]
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    severity: str
    status: str
    graph_data: dict[str, Any]
    ai_summary: str | None
    assigned_to: UUID | None
    created_at: datetime
    updated_at: datetime


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    severity: SeverityLevel | None = None
    assigned_to: UUID | None = None


class IncidentGraphResponse(BaseModel):
    incident_id: UUID
    title: str
    severity: str
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]


class IncidentExplainResponse(BaseModel):
    incident_id: UUID
    ai_summary: str
    source: Literal["llm", "local_fallback"]


class LogIngestResponse(BaseModel):
    status: str = "accepted"
    event: EventResponse
    alerts: list[AlertResponse]
    incident_id: UUID | None = None
