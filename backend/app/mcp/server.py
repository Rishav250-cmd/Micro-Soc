"""Standalone MCP SDK server exposing the shared MicroSOC tool functions."""

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # MCP SDK v2 renamed FastMCP to MCPServer.
    from mcp.server.mcpserver import MCPServer as FastMCP

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.db import SessionLocal
from app.mcp.tools import (
    block_ip as block_ip_tool,
    generate_report as generate_report_tool,
    rate_limit_ip as rate_limit_ip_tool,
    send_alert as send_alert_tool,
)

mcp = FastMCP("MicroSOC Response Tools")


@mcp.tool(description="Print and record a security alert for an incident.")
def send_alert(incident_code: str, message: str, severity: str) -> dict:
    with SessionLocal() as db:
        return send_alert_tool(db, incident_code, message, severity).model_dump()


@mcp.tool(description="Apply the configured per-minute request limit to an IP address.")
def rate_limit_ip(
    ip: str,
    reason: str,
    incident_code: str,
    limit_per_minute: int = MCP_LIMIT_PER_MINUTE,
) -> dict:
    with SessionLocal() as db:
        return rate_limit_ip_tool(
            db,
            ip,
            reason,
            incident_code,
            limit_per_minute=limit_per_minute,
        ).model_dump()


@mcp.tool(description="Add or reactivate a database record blocking an IP address.")
def block_ip(ip: str, reason: str, incident_code: str) -> dict:
    with SessionLocal() as db:
        return block_ip_tool(db, ip, reason, incident_code).model_dump()


@mcp.tool(description="Generate an incident report with detection and action history.")
def generate_report(incident_code: str) -> dict:
    with SessionLocal() as db:
        return generate_report_tool(db, incident_code).model_dump()


if __name__ == "__main__":
    mcp.run(transport="stdio")
