import httpx
from response_agent.config import MCP_SERVER_URL, USE_MOCK_MCP
from response_agent.state import AgentState


def call_mcp_tool(action: str, payload: dict) -> dict:
    """Call Rishav's HTTP MCP tool endpoint (or return simulated output in mock mode)."""
    if USE_MOCK_MCP:
        return {
            "status": "success",
            "tool": action,
            "simulated": True,
            "details": f"[MOCK] Executed '{action}' on IP {payload.get('ip')}",
        }

    with httpx.Client(timeout=10.0) as client:
        response = client.post(f"{MCP_SERVER_URL}/{action}", json=payload)
        response.raise_for_status()
        data = response.json()
        # Rishav's ToolResult returns HTTP 200 with status="failed" on tool errors
        if data.get("status") == "failed":
            raise RuntimeError(
                data.get("message") or data.get("details") or "MCP tool execution failed"
            )
        return data


def build_mcp_payload(state: AgentState) -> dict:
    recommendation = state["recommendation"]
    detection = state["detection"]
    return {
        "incident_id": recommendation.incident_id,
        "ip": detection.ip,
        "attack_type": detection.attack_type,
        "severity": detection.severity,
        "reason": recommendation.reason,
    }


def execute_action_node(state: AgentState) -> dict:
    """Execute the recommended action via MCP if approved or no approval needed."""
    if state["approval_status"] == "rejected":
        return {
            "action_result": {
                "status": "skipped",
                "reason": "Action rejected by human analyst.",
            },
            "error": None,
        }

    recommendation = state["recommendation"]
    payload = build_mcp_payload(state)

    try:
        result = call_mcp_tool(recommendation.action, payload)
        return {"action_result": result, "error": None}
    except Exception as e:
        return {
            "action_result": {"status": "failed", "tool": recommendation.action},
            "error": str(e),
        }