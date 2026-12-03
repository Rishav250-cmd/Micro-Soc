from response_agent.schemas import IncidentReport
from response_agent.state import AgentState


def _compute_containment_status(state: AgentState) -> str:
    approval_status = state.get("approval_status")
    action_result = state.get("action_result") or {}
    fallback_used = state.get("fallback_used")

    if approval_status == "rejected":
        return "rejected"
    if action_result.get("status") == "success":
        if fallback_used:
            return "partially_mitigated"
        return "mitigated"
    return "failed"


def _fallback_report(state: AgentState, incident_id: str, containment_status: str) -> IncidentReport:
    detection = state["detection"]
    recommendation = state.get("recommendation")
    risk = state.get("risk_assessment")
    action_result = state.get("action_result") or {}
    retry_count = state.get("retry_count", 0)
    fallback_used = state.get("fallback_used")

    action_name = recommendation.action if recommendation else "none"
    risk_label = risk.risk_level if risk else detection.severity

    timeline = [
        f"Detection {detection.event_id}: {detection.attack_type} from {detection.ip} (score {detection.score:.2f}).",
        f"Investigation & Risk Assessment: classified as {risk_label} risk.",
        f"Response Planner: recommended '{action_name}' (approval status: {state.get('approval_status')}).",
        f"Execution: status '{action_result.get('status', 'unknown')}' after {retry_count} retries"
        + (f" (fallback used: {fallback_used})." if fallback_used else "."),
    ]

    return IncidentReport(
        incident_id=incident_id,
        executive_summary=(
            f"Incident {incident_id} ({detection.attack_type} from {detection.ip}) assessed at "
            f"{risk_label} risk; planned '{action_name}' resulted in status '{containment_status}'."
        ),
        timeline=timeline,
        containment_status=containment_status,
        follow_up_recommendations=[
            f"Monitor {detection.ip} for repeat {detection.attack_type} attempts.",
            "Review raw access logs and verify target endpoint controls.",
        ],
    )


def reporting_node(state: AgentState) -> dict:
    """Produce the report locally without spending another Gemini request."""
    detection = state["detection"]
    recommendation = state.get("recommendation")
    incident_id = recommendation.incident_id if recommendation else f"inc_{detection.event_id}"
    containment_status = _compute_containment_status(state)

    return {"incident_report": _fallback_report(state, incident_id, containment_status)}
