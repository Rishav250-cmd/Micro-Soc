from typing import Optional, TypedDict, Literal
from response_agent.schemas import (
    Detection,
    IncidentReport,
    Recommendation,
    RiskAssessment,
)


class AgentState(TypedDict):
    detection: Detection
    investigation_notes: Optional[str]
    risk_assessment: Optional[RiskAssessment]
    recommendation: Optional[Recommendation]
    approval_status: Literal["pending", "approved", "rejected", "not_required"]
    action_result: Optional[dict]
    retry_count: int
    fallback_used: Optional[str]
    incident_report: Optional[IncidentReport]
    error: Optional[str]