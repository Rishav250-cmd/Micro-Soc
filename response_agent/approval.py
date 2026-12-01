from typing import Literal
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from langgraph.types import interrupt

from response_agent.state import AgentState


def approval_node(state: AgentState) -> dict:
    """Pause graph execution and wait for human approval on high-impact actions."""
    rec = state["recommendation"]

    # Pauses execution here until resumed with Command(resume={"decision": ...})
    human_response = interrupt({
        "incident_id": rec.incident_id,
        "action": rec.action,
        "reason": rec.reason,
        "ip": state["detection"].ip,
        "message": "Human approval required before executing high-impact action.",
    })

    decision = human_response.get("decision", "rejected")
    return {"approval_status": decision}


# --- Approval API for Trisha's Dashboard ---
router = APIRouter(prefix="/approvals", tags=["Approvals"])


class ApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str = "soc_analyst"


@router.post("/{incident_id}")
def handle_approval(incident_id: str, body: ApprovalRequest):
    """Endpoint for Trisha's Approve / Reject buttons."""
    from response_agent.agent import submit_approval

    try:
        result = submit_approval(incident_id, body.decision)
        return {
            "incident_id": incident_id,
            "approval_status": body.decision,
            "reviewer": body.reviewer,
            "result": result,
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))