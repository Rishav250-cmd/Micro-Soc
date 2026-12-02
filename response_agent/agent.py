from langgraph.types import Command
from response_agent.schemas import Detection
from response_agent.graph import response_graph


def process_detection(detection_data: dict) -> dict:
    """Run the full Day 3 Response Agent (Investigate -> Decide -> Approve -> Execute/Retry)."""
    detection = Detection(**detection_data)
    incident_id = f"inc_{detection.event_id}"

    initial_state = {
        "detection": detection,
        "investigation_notes": None,
        "recommendation": None,
        "approval_status": "pending",
        "action_result": None,
        "retry_count": 0,
        "fallback_used": None,
        "error": None,
    }

    config = {"configurable": {"thread_id": incident_id}}
    result = response_graph.invoke(initial_state, config=config)

    return {
        "incident_id": incident_id,
        "investigation_notes": result.get("investigation_notes"),
        "recommendation": result["recommendation"].model_dump(),
        "approval_status": result["approval_status"],
        "action_result": result.get("action_result"),
        "retry_count": result.get("retry_count", 0),
        "fallback_used": result.get("fallback_used"),
        "paused_for_approval": result["approval_status"] == "pending",
    }


def submit_approval(incident_id: str, decision: str) -> dict:
    """Resume a paused incident after human Approve/Reject."""
    config = {"configurable": {"thread_id": incident_id}}
    result = response_graph.invoke(
        Command(resume={"decision": decision}),
        config=config,
    )

    return {
        "incident_id": incident_id,
        "recommendation": result["recommendation"].model_dump(),
        "approval_status": result["approval_status"],
        "action_result": result.get("action_result"),
        "retry_count": result.get("retry_count", 0),
        "fallback_used": result.get("fallback_used"),
    }