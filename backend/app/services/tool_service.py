"""Plain backend functions shared by REST and MCP tool wrappers."""

import os

from sqlalchemy.orm import Session

from app.database.models import BlockedIP, Incident, RateLimit
from app.database.schemas import ToolRequest, ToolResult

RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "10"))


def _result(tool: str, status: str, message: str, data: dict, details: str) -> dict:
    return ToolResult(
        status=status,
        message=message,
        data=data,
        tool=tool,
        simulated=False,
        details=details,
    ).model_dump()


def _incident_exists(db: Session, code: str) -> bool:
    return db.query(Incident.id).filter(Incident.code == code).first() is not None


def send_alert(db: Session, request: ToolRequest, message: str) -> dict:
    """Record an alert action; delivery is represented as an audit result."""
    tool = "alert"
    if not _incident_exists(db, request.incident_id):
        return _result(tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No alert was recorded.")
    return _result(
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
        return _result(tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No rate limit was applied.")
    entry = RateLimit(
        ip=request.ip,
        incident_code=request.incident_id,
        limit_per_minute=RATE_LIMIT_PER_MINUTE,
        reason=request.reason,
    )
    db.add(entry)
    db.commit()
    return _result(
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
        return _result(tool, "failed", f"Incident {request.incident_id} was not found.", {}, "No IP was blocked.")
    existing = db.query(BlockedIP).filter(BlockedIP.ip == request.ip).first()
    if existing is None:
        db.add(BlockedIP(ip=request.ip, incident_code=request.incident_id, reason=request.reason))
        db.commit()
    return _result(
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
                "reason": incident.reason,
                "needs_approval": incident.needs_approval,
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
