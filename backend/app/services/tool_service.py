"""Plain backend functions shared by REST and MCP tool wrappers."""

from sqlalchemy.orm import Session

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.models import BlockedIP, Incident, RateLimitedIP
from app.database.schemas import ToolRequest, ToolResult
from app.services.incident_service import add_action_log

RATE_LIMIT_PER_MINUTE = MCP_LIMIT_PER_MINUTE


def _result(db: Session, request: ToolRequest, tool: str, status: str, message: str, data: dict, details: str) -> dict:
    result = ToolResult(
        status=status,
        message=message,
        data=data,
        tool=tool,
        simulated=False,
        details=details,
    ).model_dump()
    add_action_log(db, request.incident_id, tool, request.model_dump(), result)
    return result


def _incident_exists(db: Session, code: str) -> bool:
    return db.query(Incident.id).filter(Incident.code == code).first() is not None


def send_alert(db: Session, request: ToolRequest, message: str) -> dict:
    """Record an alert action; delivery is represented as an audit result."""
    tool = "alert"
    if not _incident_exists(db, request.incident_id):
        return _result(db, request, tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No alert was recorded.")
    return _result(
        db,
        request,
        tool,
        "success",
        message,
        {"incident_id": request.incident_id, "ip": request.ip, "message": message},
        f"Alert recorded for {request.ip}.",
    )


def rate_limit_ip(db: Session, request: ToolRequest) -> dict:
    """Apply the configured per-minute rate limit to the incident IP."""
    tool = "rate_limit"
    if not _incident_exists(db, request.incident_id):
        return _result(db, request, tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No rate limit was applied.")
    entry = db.query(RateLimitedIP).filter(RateLimitedIP.ip == request.ip).first()
    if entry is None:
        entry = RateLimitedIP(
            ip=request.ip,
            incident_id=request.incident_id,
            limit_per_minute=RATE_LIMIT_PER_MINUTE,
            reason=request.reason,
        )
        db.add(entry)
    else:
        entry.incident_id = request.incident_id
        entry.limit_per_minute = RATE_LIMIT_PER_MINUTE
        entry.reason = request.reason
        entry.active = True
    return _result(
        db,
        request,
        tool,
        "success",
        f"Rate limit set to {RATE_LIMIT_PER_MINUTE} requests per minute.",
        {"incident_id": request.incident_id, "ip": request.ip, "limit_per_minute": RATE_LIMIT_PER_MINUTE},
        f"Applied configured rate limit to {request.ip}.",
    )


def block_ip(db: Session, request: ToolRequest) -> dict:
    """Add the incident IP to the blocked IP table."""
    tool = "block_ip"
    if not _incident_exists(db, request.incident_id):
        return _result(db, request, tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No IP was blocked.")
    existing = db.query(BlockedIP).filter(BlockedIP.ip == request.ip).first()
    if existing is None:
        db.add(BlockedIP(ip=request.ip, incident_id=request.incident_id, reason=request.reason))
    else:
        existing.incident_id = request.incident_id
        existing.reason = request.reason
        existing.active = True
    return _result(
        db,
        request,
        tool,
        "success",
        f"IP {request.ip} is blocked.",
        {"incident_id": request.incident_id, "ip": request.ip},
        "IP block is stored in the backend.",
    )


def generate_report(db: Session) -> dict:
    """Create a compact backend-only incident report."""
    incidents = db.query(Incident).order_by(Incident.id.desc()).all()
    return {
        "incident_count": len(incidents),
        "incidents": [
            {
                "incident_id": incident.code,
                "status": incident.status,
                "action": incident.action,
                "action_reason": incident.action_reason,
                "approval": incident.approval,
            }
            for incident in incidents
        ],
    }


def _send_alert_from_request(db: Session, request: ToolRequest) -> dict:
    return send_alert(db, request, message=request.reason)


TOOL_FUNCTIONS = {
    "alert": _send_alert_from_request,
    "rate_limit": rate_limit_ip,
    "block_ip": block_ip,
}
