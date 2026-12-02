from typing import Optional, TypedDict, Literal
from response_agent.schemas import Detection, Recommendation


class AgentState(TypedDict):
    detection: Detection
    investigation_notes: Optional[str]
    recommendation: Optional[Recommendation]
    approval_status: Literal["pending", "approved", "rejected", "not_required"]
    action_result: Optional[dict]
    retry_count: int
    fallback_used: Optional[str]
    error: Optional[str]