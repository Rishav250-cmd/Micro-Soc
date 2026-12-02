from langgraph.types import Command
from response_agent.schemas import Detection
from response_agent.graph import response_graph


def process_detection(detection_data: dict) -> dict:
    """Run the multi-agent pipeline (Investigate -> Assess Risk -> Plan -> Approve -> Execute -> Report)."""
    detection = Detection(**detection_data)
    incident_id = f"inc_{detection.event_id}"

    initial_state = {
        "detection": detection,
        "investigation_notes": None,
        "risk_assessment": None,
        "recommendation": None,
        "approval_status": "pending",
        "action_result": None,
        "retry_count": 0,
        "fallback_used": None,
        "incident_report": None,
        "error": None,
    }

    config = {"configurable": {"thread_id": incident_id}}
    result = response_graph.invoke(initial_state, config=config)

    risk = result.get("risk_assessment")
    report = result.get("incident_report")

    return {
        "incident_id": incident_id,
        "investigation_notes": result.get("investigation_notes"),
        "risk_assessment": risk.model_dump() if risk else None,
        "recommendation": result["recommendation"].model_dump(),
        "approval_status": result["approval_status"],
        "action_result": result.get("action_result"),
        "retry_count": result.get("retry_count", 0),
        "fallback_used": result.get("fallback_used"),
        "incident_report": report.model_dump() if report else None,
        "paused_for_approval": result["approval_status"] == "pending",
    }


def submit_approval(incident_id: str, decision: str) -> dict:
    """Resume a paused incident after human Approve/Reject and generate the final report."""
    config = {"configurable": {"thread_id": incident_id}}
    result = response_graph.invoke(
        Command(resume={"decision": decision}),
        config=config,
    )

    risk = result.get("risk_assessment")
    report = result.get("incident_report")

    return {
        "incident_id": incident_id,
        "risk_assessment": risk.model_dump() if risk else None,
        "recommendation": result["recommendation"].model_dump(),
        "approval_status": result["approval_status"],
        "action_result": result.get("action_result"),
        "retry_count": result.get("retry_count", 0),
        "fallback_used": result.get("fallback_used"),
        "incident_report": report.model_dump() if report else None,
    }