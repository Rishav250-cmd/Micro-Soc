"""HTTP routes for Vaibhav's response agent and the backend report tool."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.db import get_db
from app.database.schemas import IncidentCodeRequest, ToolRequest, ToolResult
from app.mcp.tools import block_ip, generate_report, rate_limit_ip, send_alert

router = APIRouter()


@router.post("/alert", response_model=ToolResult)
def alert_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    return send_alert(db, request.incident_id, request.reason, request.severity)


@router.post("/rate_limit", response_model=ToolResult)
def rate_limit_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    return rate_limit_ip(
        db,
        request.ip,
        request.reason,
        request.incident_id,
        limit_per_minute=MCP_LIMIT_PER_MINUTE,
    )


@router.post("/block_ip", response_model=ToolResult)
def block_ip_tool(request: ToolRequest, db: Session = Depends(get_db)) -> ToolResult:
    return block_ip(db, request.ip, request.reason, request.incident_id)


@router.post("/report", response_model=ToolResult)
def report_tool(request: IncidentCodeRequest, db: Session = Depends(get_db)) -> ToolResult:
    return generate_report(db, request.incident_id)
