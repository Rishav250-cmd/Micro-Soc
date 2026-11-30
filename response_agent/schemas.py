from typing import Literal
from pydantic import BaseModel, Field


class Detection(BaseModel):
    event_id: str = Field(..., description="Unique ID of the log event")
    ip: str = Field(..., description="Source IP address")
    attack_type: str = Field(..., description="e.g., SQL Injection, XSS, Brute Force, Traffic Spike")
    severity: Literal["low", "medium", "high", "critical"]
    score: float = Field(..., ge=0.0, le=1.0, description="Confidence score from rules/LSTM")
    reason: str = Field(..., description="Detection reason from rules or ML model")


class Recommendation(BaseModel):
    incident_id: str = Field(..., description="Incident ID linked to this detection")
    action: Literal["alert", "rate_limit", "block_ip"] = Field(
        ..., description="Chosen mitigation action"
    )
    reason: str = Field(
        ..., description="Concise justification referencing attack type, severity, and score"
    )
    needs_approval: bool = Field(
        ..., description="True for high-impact actions like block_ip; False otherwise"
    )