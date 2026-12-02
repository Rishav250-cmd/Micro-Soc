"""Pydantic models for investigation input and output."""

from typing import Literal

from pydantic import BaseModel, Field


AttackType = Literal["sqli", "xss", "brute_force", "traffic_spike"]
Severity = Literal["low", "medium", "high", "critical"]


class DetectionIn(BaseModel):
    """Detection fields received from the MicroSOC detector."""

    event_id: str
    ip: str
    attack_type: AttackType
    severity: Severity
    score: float = Field(ge=0.0, le=1.0)
    reason: str


class InvestigationOut(BaseModel):
    """Evidence-based risk summary returned by the Investigation agent."""

    event_id: str
    risk_level: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str
    evidence: list[str]
    recommended_focus: str
    source: Literal["rules", "llm", "error"] = "rules"
