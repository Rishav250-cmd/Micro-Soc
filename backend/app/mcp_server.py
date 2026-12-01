"""MCP SDK wrapper over the same plain backend action functions as REST."""

from mcp.server.mcpserver import MCPServer

from app.database.db import SessionLocal
from app.mcp.tools import block_ip as block_ip_tool
from app.mcp.tools import rate_limit_ip as rate_limit_ip_tool
from app.mcp.tools import send_alert as send_alert_tool

mcp = MCPServer("MicroSOC")


def _run_tool(name: str, incident_id: str, ip: str, attack_type: str, severity: str, reason: str) -> dict:
    with SessionLocal() as db:
        if name == "alert":
            result = send_alert_tool(db, incident_id, reason, severity)
        elif name == "rate_limit":
            result = rate_limit_ip_tool(db, ip, reason, incident_id)
        else:
            result = block_ip_tool(db, ip, reason, incident_id)
        return result.model_dump()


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
