"""Plain Python implementations of the MicroSOC response tools.

Tools and inputs:
- ``block_ip(db, ip, reason, incident_code)``
- ``rate_limit_ip(db, ip, reason, incident_code, limit_per_minute=10)``
- ``send_alert(db, incident_code, message, severity)``
- ``generate_report(db, incident_code)`` (backend use only)

Each function returns a ``ToolResult`` with ``status``, ``message``, ``data``,
``tool``, ``simulated`` and ``details``. Status is ``success`` or ``failed``.
"""

import ipaddress
from pathlib import Path
from typing import Callable

from sqlalchemy.orm import Session

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.models import ActionLog, BlockedIP, Detection, Incident, RateLimitedIP
from app.database.schemas import ToolResult
from app.services.incident_service import add_action_log, get_incident

ALERT_LOG_PATH = Path(__file__).resolve().parents[2] / "alerts.log"
VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def _failed(tool: str, message: str, details: str = "") -> ToolResult:
    return ToolResult(
        status="failed",
        message=message,
        data={},
        tool=tool,
        simulated=False,
        details=details or message,
    )


def _valid_ip(ip: str) -> bool:
    if not isinstance(ip, str) or not ip.strip():
        return False
    ipaddress.ip_address(ip.strip())
    return True


def _run_tool(
    db: Session,
    tool: str,
    incident_code: str,
    inputs: dict,
    operation: Callable[[Incident], ToolResult],
) -> ToolResult:
    """Run one action safely, then audit it and update its incident."""
    incident = None
    try:
        if not isinstance(incident_code, str) or not incident_code.strip():
            result = _failed(tool, "incident code is required")
        else:
            incident = get_incident(db, incident_code)
            if incident is None:
                result = _failed(tool, "incident not found")
            else:
                result = operation(incident)
    except Exception as exc:
        db.rollback()
        result = _failed(tool, f"{tool} failed: {exc}")

    try:
        incident = get_incident(db, incident_code) if isinstance(incident_code, str) else None
        if incident is not None:
            incident.action = tool
            incident.status = "executed" if result.status == "success" else "failed"
            incident.action_reason = result.message
        add_action_log(db, incident_code or "", tool, inputs, result.model_dump())
    except Exception as exc:
        db.rollback()
        return _failed(tool, f"{tool} result could not be saved: {exc}")
    return result


def block_ip(db: Session, ip: str, reason: str, incident_code: str) -> ToolResult:
    """Add or reactivate an IP block in the database."""
    tool = "block_ip"
    inputs = {"ip": ip, "reason": reason, "incident_code": incident_code}

    def execute(incident: Incident) -> ToolResult:
        try:
            if not _valid_ip(ip):
                return _failed(tool, "invalid IP address")
        except ValueError:
            return _failed(tool, "invalid IP address")
        if ip.strip() == "127.0.0.1":
            return _failed(tool, "refusing to block 127.0.0.1")
        if not isinstance(reason, str) or not reason.strip():
            return _failed(tool, "reason is required")

        row = db.query(BlockedIP).filter(BlockedIP.ip == ip.strip()).first()
        if row is None:
            db.add(
                BlockedIP(
                    ip=ip.strip(),
                    reason=reason.strip(),
                    incident_id=incident.code,
                    active=True,
                )
            )
        else:
            row.reason = reason.strip()
            row.incident_id = incident.code
            row.active = True
        return ToolResult(
            status="success",
            message=f"IP {ip.strip()} is blocked.",
            data={"ip": ip.strip(), "incident_id": incident.code},
            tool=tool,
            simulated=False,
            details="IP block stored in the database.",
        )

    return _run_tool(db, tool, incident_code, inputs, execute)


def rate_limit_ip(
    db: Session,
    ip: str,
    reason: str,
    incident_code: str,
    limit_per_minute: int = MCP_LIMIT_PER_MINUTE,
) -> ToolResult:
    """Add or reactivate a rate limit for an IP."""
    tool = "rate_limit"
    inputs = {
        "ip": ip,
        "reason": reason,
        "incident_code": incident_code,
        "limit_per_minute": limit_per_minute,
    }

    def execute(incident: Incident) -> ToolResult:
        try:
            if not _valid_ip(ip):
                return _failed(tool, "invalid IP address")
        except ValueError:
            return _failed(tool, "invalid IP address")
        if not isinstance(reason, str) or not reason.strip():
            return _failed(tool, "reason is required")
        if isinstance(limit_per_minute, bool) or not isinstance(limit_per_minute, int) or limit_per_minute < 1:
            return _failed(tool, "limit_per_minute must be a positive integer")

        row = db.query(RateLimitedIP).filter(RateLimitedIP.ip == ip.strip()).first()
        if row is None:
            db.add(
                RateLimitedIP(
                    ip=ip.strip(),
                    limit_per_minute=limit_per_minute,
                    reason=reason.strip(),
                    incident_id=incident.code,
                    active=True,
                )
            )
        else:
            row.limit_per_minute = limit_per_minute
            row.reason = reason.strip()
            row.incident_id = incident.code
            row.active = True
        return ToolResult(
            status="success",
            message=f"Rate limit set to {limit_per_minute} requests per minute.",
            data={"ip": ip.strip(), "incident_id": incident.code, "limit_per_minute": limit_per_minute},
            tool=tool,
            simulated=False,
            details="Rate limit stored in the database.",
        )

    return _run_tool(db, tool, incident_code, inputs, execute)


def send_alert(db: Session, incident_code: str, message: str, severity: str) -> ToolResult:
    """Print and append an alert entry to alerts.log."""
    tool = "alert"
    inputs = {"incident_code": incident_code, "message": message, "severity": severity}

    def execute(incident: Incident) -> ToolResult:
        if not isinstance(message, str) or not message.strip():
            return _failed(tool, "message is required")
        if not isinstance(severity, str) or severity.lower() not in VALID_SEVERITIES:
            return _failed(tool, "severity must be low, medium, high, or critical")
        line = f"[{severity.lower()}] {incident.code}: {message.strip()}"
        print(line)
        with ALERT_LOG_PATH.open("a", encoding="utf-8") as alerts_file:
            alerts_file.write(line + "\n")
        return ToolResult(
            status="success",
            message="Alert recorded.",
            data={"incident_id": incident.code, "message": message.strip(), "severity": severity.lower()},
            tool=tool,
            simulated=False,
            details=line,
        )

    return _run_tool(db, tool, incident_code, inputs, execute)


def generate_report(db: Session, incident_code: str) -> ToolResult:
    """Return detection context, response state, and the incident action history."""
    tool = "generate_report"
    inputs = {"incident_code": incident_code}

    def execute(incident: Incident) -> ToolResult:
        detection = db.query(Detection).filter(Detection.id == incident.detection_id).first()
        if detection is None:
            return _failed(tool, "detection not found for incident")
        history = (
            db.query(ActionLog)
            .filter(ActionLog.incident_id == incident.code)
            .order_by(ActionLog.id.asc())
            .all()
        )
        data = {
            "incident_id": incident.code,
            "detection": {
                "id": detection.id,
                "event_id": detection.event_id,
                "attack_type": detection.attack_type,
                "severity": detection.severity,
                "score": detection.score,
                "reason": detection.reason,
            },
            "rule_reason": detection.reason,
            "action_taken": incident.action,
            "action_reason": incident.action_reason,
            "approval": incident.approval,
            "status": incident.status,
            "action_logs": [
                {
                    "id": row.id,
                    "tool": row.tool,
                    "input": row.input,
                    "result_status": row.result_status,
                    "result_message": row.result_message,
                    "created_at": row.created_at.isoformat(),
                }
                for row in history
            ],
        }
        return ToolResult(
            status="success",
            message="Incident report generated.",
            data=data,
            tool=tool,
            simulated=False,
            details=f"Report generated for {incident.code}.",
        )

    return _run_tool(db, tool, incident_code, inputs, execute)
