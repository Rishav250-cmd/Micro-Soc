"""Pydantic schemas for API input and output."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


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
    created_at: datetime
    incident_code: str | None = None

    model_config = ConfigDict(from_attributes=True)


class ToolRequest(BaseModel):
    incident_id: str
    ip: str
    attack_type: str
    severity: str
    reason: str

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
