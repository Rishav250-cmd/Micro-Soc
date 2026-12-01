"""Approval endpoint that resumes the response agent by incident code."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Incident
from app.database.schemas import ApprovalRequest
from app.routes.incidents import incident_view
from app.agent_bridge import ensure_repository_root_on_path

router = APIRouter()


@router.post("/{incident_id}")
def decide_approval(
    incident_id: str,
    body: ApprovalRequest,
    db: Session = Depends(get_db),
) -> dict:
    incident = db.query(Incident).filter(Incident.code == incident_id).first()
    if incident is None:
        return {
            "status": "failed",
            "message": f"Incident {incident_id} was not found.",
            "incident_id": incident_id,
        }
    if incident.status != "pending_approval":
        return {
            "status": "failed",
            "message": f"Incident {incident_id} is not awaiting approval.",
            "incident": incident_view(incident),
        }

    # Persist the human decision before resuming the agent graph.
    incident.approval = body.decision
    db.commit()

    try:
        ensure_repository_root_on_path()
        # submit_approval is defined in response_agent.agent (not approval.py).
        from response_agent.agent import submit_approval

        result = submit_approval(incident_id, body.decision)
        action_result = result.get("action_result") or {}
        action_failed = action_result.get("status") == "failed"
        incident.status = "failed" if action_failed else (
            "executed" if body.decision == "approved" else "closed"
        )
        db.commit()
        return {
            "status": "failed" if action_failed else "success",
            "message": (
                f"Approval was recorded, but the action failed: {action_result.get('message', 'unknown tool error')}"
                if action_failed
                else f"Approval decision {body.decision} recorded."
            ),
            "incident": incident_view(incident),
            "result": result,
        }
    except Exception as exc:
        incident.status = "failed"
        incident.action_reason = f"Approval resume failed: {exc}"
        db.commit()
        return {
            "status": "failed",
            "message": f"Approval was recorded, but the response agent failed: {exc}",
            "incident": incident_view(incident),
        }
