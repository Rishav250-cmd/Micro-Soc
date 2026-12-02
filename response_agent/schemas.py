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


class RiskAssessment(BaseModel):
    risk_level: Literal["low", "medium", "high", "critical"] = Field(
        ..., description="Assessed operational risk level after combining detection and investigation"
    )
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Calibrated risk score")
    false_positive_likelihood: Literal["low", "medium", "high"] = Field(
        ..., description="Estimated likelihood that the detection is benign"
    )
    impact_summary: str = Field(..., description="Potential impact if unmitigated")
    recommended_urgency: Literal["routine", "elevated", "immediate"] = Field(
        ..., description="Response urgency tier"
    )


class IncidentReport(BaseModel):
    incident_id: str = Field(..., description="Incident ID covered by this report")
    executive_summary: str = Field(..., description="Concise summary of threat, risk, and outcome")
    timeline: list[str] = Field(..., description="Ordered sequence of agent and analyst events")
    containment_status: Literal["mitigated", "partially_mitigated", "rejected", "failed"] = Field(
        ..., description="Final containment outcome"
    )
    follow_up_recommendations: list[str] = Field(
        ..., description="Next verification or hardening steps for SOC analysts"
    )