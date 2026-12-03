import time
from response_agent import actions
from response_agent.config import MAX_RETRIES, FALLBACK_ACTION_MAP
from response_agent.state import AgentState


def retry_and_fallback_node(state: AgentState) -> dict:
    """Retry a failed MCP action; if all retries fail, try a fallback action."""
    original_action = state["recommendation"].action
    payload = actions.build_mcp_payload(state)
    last_error = state.get("error", "Unknown error")
    attempts = 0

    # 1. Retry the original action
    for attempt in range(1, MAX_RETRIES + 1):
        attempts = attempt
        try:
            result = actions.call_mcp_tool(original_action, payload)
            result["retried"] = attempt
            return {
                "action_result": result,
                "retry_count": attempts,
                "error": None,
            }
        except Exception as e:
            last_error = str(e)
            time.sleep(0.2)

    # 2. If retries exhaust, try a safer fallback action
    fallback_action = FALLBACK_ACTION_MAP.get(original_action)
    if fallback_action:
        try:
            fallback_payload = dict(payload)
            fallback_payload["reason"] = (
                f"Fallback to '{fallback_action}' after '{original_action}' failed: {last_error}"
            )
            result = actions.call_mcp_tool(fallback_action, fallback_payload)
            result["fallback_from"] = original_action
            return {
                "action_result": result,
                "retry_count": attempts,
                "fallback_used": fallback_action,
                "error": None,
            }
        except Exception as fallback_err:
            last_error = f"Original ({last_error}) | Fallback ({fallback_err})"

    # 3. Graceful failure without crashing the system
    return {
        "action_result": {
            "status": "failed",
            "tool": original_action,
            "fallback_attempted": fallback_action,
            "message": last_error,
        },
        "retry_count": attempts,
        "fallback_used": fallback_action,
        "error": last_error,
    }
