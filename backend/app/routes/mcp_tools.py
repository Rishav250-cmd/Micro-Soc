"""HTTP routes for Vaibhav's response agent and the backend report tool."""

from fastapi import APIRouter, Depends
import ipaddress
from sqlalchemy.orm import Session

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.db import get_db
from app.database.models import Incident
from app.database.schemas import IncidentCodeRequest, ToolRequest, ToolResult
from app.mcp.tools import block_ip, generate_report, rate_limit_ip, send_alert

router = APIRouter()


def _hold_for_approval(db: Session, request: ToolRequest, action: str) -> ToolResult | None:
    """Pause non-alert actions on high-risk incidents until analyst approval."""
    incident = db.query(Incident).filter(Incident.code == request.incident_id).first()
    if incident is None:
        return None
    try:
        ipaddress.ip_address(request.ip)
    except ValueError:
        return None
    if incident.approval == "rejected":
        return ToolResult(
            status="failed",
            message="The analyst rejected this incident action.",
            data={},
            tool=action,
            simulated=False,
            details="Rejected actions cannot be executed.",
        )
    if incident.severity not in {"high", "critical"} or incident.approval == "approved":
        return None

    incident.action = action
    incident.approval = "pending"
    incident.status = "pending_approval"
    incident.action_reason = (
        f"High or critical severity requires analyst approval before {action}. "
        f"{request.reason}"
    )
    incident.action_result = {
        "status": "awaiting_approval",
        "source": "backend_fallback",
        "requested_action": action,
        "message": "Analyst review is required before this action.",
    }
    db.commit()
    return ToolResult(
        status="pending_approval",
        message="Action paused for analyst approval.",
        data={"incident_id": incident.code, "action": action},
        tool=action,
        simulated=False,
        details=incident.action_reason,
    )


@router.post("/alert", response_model=ToolResult)
def alert_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    return send_alert(db, request.incident_id, request.reason, request.severity)


@router.post("/rate_limit", response_model=ToolResult)
def rate_limit_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    held = _hold_for_approval(db, request, "rate_limit")
    if held is not None:
        return held
    return rate_limit_ip(
        db,
        request.ip,
        request.reason,
        request.incident_id,
        limit_per_minute=MCP_LIMIT_PER_MINUTE,
    )


@router.post("/block_ip", response_model=ToolResult)
def block_ip_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    held = _hold_for_approval(db, request, "block_ip")
    if held is not None:
        return held
    return block_ip(db, request.ip, request.reason, request.incident_id)


@router.post("/report", response_model=ToolResult)
def report_tool(request: IncidentCodeRequest, db: Session = Depends(get_db)) -> ToolResult:
    return generate_report(db, request.incident_id)
