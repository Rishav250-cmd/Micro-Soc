"""Human approval queue and response-agent resume endpoint."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.agent_bridge import ensure_repository_root_on_path
from app.database.db import get_db
from app.database.models import Incident
from app.config import MCP_LIMIT_PER_MINUTE
from app.database.schemas import ApprovalRequest
from app.mcp.tools import block_ip, rate_limit_ip
from app.services.incident_service import add_action_log

router = APIRouter()


def _pending_reason(incident: Incident) -> str | None:
    if not isinstance(incident.action_result, dict) or incident.action_result.get("source") != "backend_fallback":
        return incident.action_reason

    detail = (incident.action_reason or "").lower()
    if "resource_exhausted" in detail or "quota" in detail or "429" in detail:
        return (
            f"Gemini's request quota is exhausted. The response fallback proposes "
            f"{incident.action or 'a response action'}; analyst approval is required before it runs."
        )
    if "run limit" in detail or "interrupted" in detail:
        return "The agent run limit was reached. This proposed action is waiting for analyst review."
    return "The response planner was unavailable. This proposed action is waiting for analyst review."


@router.get("/pending")
def pending_approvals(db: Session = Depends(get_db)) -> list[dict]:
    """List incidents paused for a human decision."""
    incidents = (
        db.query(Incident)
        .filter(Incident.approval == "pending", Incident.status == "pending_approval")
        .order_by(Incident.id.asc())
        .all()
    )
    return [
        {
            "code": incident.code,
            "ip": incident.ip,
            "action": incident.action,
            "reason": _pending_reason(incident),
            "severity": incident.severity,
        }
        for incident in incidents
    ]


@router.post("/{incident_code}")
def decide_approval(
    incident_code: str,
    body: ApprovalRequest,
    db: Session = Depends(get_db),
) -> dict:
    incident = db.query(Incident).filter(Incident.code == incident_code).first()
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_code} not found")
    if incident.approval == "approved":
        raise HTTPException(status_code=409, detail=f"Incident {incident_code} is already approved")
    if incident.approval == "rejected":
        raise HTTPException(status_code=409, detail=f"Incident {incident_code} is already rejected")
    if incident.approval != "pending" or incident.status != "pending_approval":
        raise HTTPException(status_code=409, detail=f"Incident {incident_code} is not awaiting approval")

    fallback_review = (
        isinstance(incident.action_result, dict)
        and incident.action_result.get("source") == "backend_fallback"
    )
    if fallback_review:
        if body.decision == "rejected":
            incident.approval = "rejected"
            incident.status = "closed"
            incident.action_result = {
                "status": "skipped",
                "source": "backend_fallback",
                "message": "The analyst rejected the proposed fallback action.",
            }
            db.commit()
            add_action_log(
                db,
                incident_code,
                "approval",
                {"decision": body.decision, "reviewer": body.reviewer},
                incident.action_result,
            )
            return {
                "status": "success",
                "incident_id": incident_code,
                "approval_status": "rejected",
                "reviewer": body.reviewer,
                "result": incident.action_result,
            }

        incident.approval = "approved"
        db.commit()
        fallback_action = incident.action_result.get("requested_action") or incident.action
        fallback_reason = incident.action_reason or "Analyst-approved fallback action"
        if fallback_action == "block_ip":
            result = block_ip(db, incident.ip, fallback_reason, incident.code)
        elif fallback_action == "rate_limit":
            result = rate_limit_ip(
                db,
                incident.ip,
                fallback_reason,
                incident.code,
                limit_per_minute=MCP_LIMIT_PER_MINUTE,
            )
        else:
            raise HTTPException(status_code=409, detail="Unsupported fallback action")
        incident.action_result = result.model_dump()
        incident.approval = "approved"
        incident.status = "executed" if result.status == "success" else "failed"
        db.commit()
        return {
            "status": result.status,
            "incident_id": incident_code,
            "approval_status": "approved",
            "reviewer": body.reviewer,
            "result": result.model_dump(),
        }

    # Store the decision before resuming the interrupted graph.
    incident.approval = body.decision
    db.commit()

    try:
        ensure_repository_root_on_path()
        from response_agent.agent import submit_approval

        result = submit_approval(incident_code, body.decision)
        approval_status = result.get("approval_status", body.decision)
        action_result = result.get("action_result")
        incident.approval = approval_status
        incident.action_result = action_result
        if isinstance(action_result, dict) and action_result.get("status") == "failed":
            incident.status = "failed"
        elif approval_status == "rejected":
            incident.status = "closed"
        elif approval_status == "approved" and isinstance(action_result, dict) and action_result.get("status") == "success":
            incident.status = "executed"
        else:
            incident.status = "failed"
        db.commit()
        return {
            "status": (
                "failed"
                if isinstance(action_result, dict) and action_result.get("status") == "failed"
                else "success"
            ),
            "incident_id": incident_code,
            "approval_status": approval_status,
            "reviewer": body.reviewer,
            "result": result,
        }
    except Exception as exc:
        incident.status = "failed"
        incident.action_reason = f"Approval resume failed: {exc}"
        db.commit()
        try:
            add_action_log(
                db,
                incident_code,
                "approval",
                {"decision": body.decision, "reviewer": body.reviewer},
                {"status": "failed", "message": str(exc)},
            )
        except Exception:
            db.rollback()
        raise HTTPException(status_code=500, detail=f"Could not resume incident {incident_code}: {exc}") from exc
