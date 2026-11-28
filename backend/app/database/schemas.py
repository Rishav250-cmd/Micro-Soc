"""Pydantic schemas for API input and output."""

from datetime import datetime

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

    model_config = ConfigDict(from_attributes=True)
