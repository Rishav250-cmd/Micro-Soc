from typing import Optional, TypedDict, Literal
from response_agent.schemas import Detection, Recommendation


class AgentState(TypedDict):
    detection: Detection
    recommendation: Optional[Recommendation]
    # Placeholders for Day 2 (Human-in-the-Loop & MCP tool execution)
    approval_status: Literal["pending", "approved", "rejected", "not_required"]
    action_result: Optional[dict]
    error: Optional[str]