"""Pydantic schemas for API input and output."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator


class LogEventIn(BaseModel):
    """Fields accepted when creating a log event."""

    time: datetime
    ip: str
    method: str
    url: str
    status: int
    payload: str = ""
    label: str | None = None


class LogEventOut(LogEventIn):
    """Log event fields returned by the API."""

    id: int
    blocked: bool = False
    rate_limited: bool = False
    classification_status: str = "pending"
    classification_label: str | None = None
    classification_score: float | None = None
    classification_source: str | None = None
    classification_reason: str | None = None

    model_config = ConfigDict(from_attributes=True)


class DetectionOut(BaseModel):
    """Detection fields returned by the API."""

    id: int
    event_id: int
    ip: str
    attack_type: str
    severity: str
    score: float
    reason: str
    ml_score: float | None = None
    ml_label: str | None = None
    source: Literal["rule", "ml"] = "rule"
    created_at: datetime
    incident_code: str | None = None

    @field_validator("source", mode="before")
    @classmethod
    def default_missing_source(cls, value):
        if value in {"ml", "lstm"}:
            return "ml"
        return "rule"

    model_config = ConfigDict(from_attributes=True)


class IncidentOut(BaseModel):
    id: int
    code: str
    detection_id: int
    event_id: int
    ip: str
    attack_type: str
    severity: str
    score: float
    action: str | None
    action_reason: str | None
    approval: Literal["not_required", "pending", "approved", "rejected"]
    status: Literal["open", "pending_approval", "executed", "failed", "closed"]
    verified: Literal["yes", "no"] = "no"
    action_result: dict | None = None
    ml_score: float | None = None
    ml_label: str | None = None
    source: Literal["rule", "ml"] = "rule"
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentUpdate(BaseModel):
    action: str | None = None
    status: Literal["open", "pending_approval", "executed", "failed", "closed"] | None = None
    verified: Literal["yes", "no"] | None = None

    model_config = ConfigDict(extra="forbid")


class ToolRequest(BaseModel):
    incident_id: str
    ip: str
    attack_type: str
    severity: str
    reason: str

    model_config = ConfigDict(extra="forbid")


class IncidentCodeRequest(BaseModel):
    incident_id: str

    model_config = ConfigDict(extra="forbid")


class ToolResult(BaseModel):
    """Common result shape returned by both HTTP and MCP tools."""

    status: str
    message: str
    data: dict
    tool: str
    simulated: bool = False
    details: str


class ApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str = "soc_analyst"

    model_config = ConfigDict(extra="forbid")
