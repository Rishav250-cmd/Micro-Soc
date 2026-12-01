"""MCP SDK wrapper over the same plain backend action functions as REST."""

from mcp.server.mcpserver import MCPServer

from app.database.db import SessionLocal
from app.database.schemas import ToolRequest
from app.services.tool_service import TOOL_FUNCTIONS

mcp = MCPServer("MicroSOC")


def _run_tool(name: str, incident_id: str, ip: str, attack_type: str, severity: str, reason: str) -> dict:
    request = ToolRequest(
        incident_id=incident_id,
        ip=ip,
        attack_type=attack_type,
        severity=severity,
        reason=reason,
    )
    with SessionLocal() as db:
        return TOOL_FUNCTIONS[name](db, request)


@mcp.tool()
def alert(incident_id: str, ip: str, attack_type: str, severity: str, reason: str) -> dict:
    """Send an alert with message equal to the supplied reason."""
    return _run_tool("alert", incident_id, ip, attack_type, severity, reason)


@mcp.tool()
def rate_limit(incident_id: str, ip: str, attack_type: str, severity: str, reason: str) -> dict:
    """Apply the configured request limit to an IP."""
    return _run_tool("rate_limit", incident_id, ip, attack_type, severity, reason)


@mcp.tool()
def block_ip(incident_id: str, ip: str, attack_type: str, severity: str, reason: str) -> dict:
    """Block the incident's source IP."""
    return _run_tool("block_ip", incident_id, ip, attack_type, severity, reason)
