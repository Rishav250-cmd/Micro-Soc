import os
import httpx
from response_agent.state import AgentState

MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8001/mcp/tools")
USE_MOCK_MCP = os.getenv("USE_MOCK_MCP", "true").lower() == "true"


def call_mcp_tool(action: str, payload: dict) -> dict:
    """Call Rishav's MCP tool endpoint (or return a simulated result in mock mode)."""
    if USE_MOCK_MCP:
        return {
            "status": "success",
            "tool": action,
            "simulated": True,
            "details": f"[MOCK] Executed '{action}' on IP {payload.get('ip')}",
        }

    # Live call to Rishav's MCP server
    with httpx.Client(timeout=10.0) as client:
        response = client.post(f"{MCP_SERVER_URL}/{action}", json=payload)
        response.raise_for_status()
        return response.json()


def execute_action_node(state: AgentState) -> dict:
    """Execute the recommended action via MCP if approved or no approval needed."""
    recommendation = state["recommendation"]
    detection = state["detection"]
    approval_status = state["approval_status"]

    if approval_status == "rejected":
        return {
            "action_result": {
                "status": "skipped",
                "reason": "Action rejected by human analyst.",
            }
        }

    payload = {
        "incident_id": recommendation.incident_id,
        "ip": detection.ip,
        "attack_type": detection.attack_type,
        "severity": detection.severity,
        "reason": recommendation.reason,
    }

    try:
        result = call_mcp_tool(recommendation.action, payload)
        return {"action_result": result, "error": None}
    except Exception as e:
        return {"action_result": {"status": "failed"}, "error": str(e)}