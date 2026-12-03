from langchain_core.messages import HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI

from response_agent.config import LLM_MODEL, LLM_TEMPERATURE, LLM_REQUEST_TIMEOUT_SECONDS
from response_agent.llm_status import note_llm_failure, quota_is_exhausted
from response_agent.schemas import IncidentReport
from response_agent.state import AgentState

REPORTING_SYSTEM_PROMPT = """You are a SOC Incident Reporting Agent.
Synthesize the investigation, risk assessment, response plan, analyst approval, and tool execution
into a clear, factual IncidentReport for SOC handoff.
Keep timeline entries concise and chronological, and list practical follow-up verification steps."""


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
    """Agent 4: Produce a structured post-incident report."""
    detection = state["detection"]
    recommendation = state.get("recommendation")
    incident_id = recommendation.incident_id if recommendation else f"inc_{detection.event_id}"
    containment_status = _compute_containment_status(state)

    risk = state.get("risk_assessment")
    action_result = state.get("action_result") or {}

    user_message = (
        f"Incident ID: {incident_id}\n"
        f"Detection: {detection.model_dump()}\n"
        f"Investigation Notes: {state.get('investigation_notes')}\n"
        f"Risk Assessment: {risk.model_dump() if risk else 'N/A'}\n"
        f"Recommendation: {recommendation.model_dump() if recommendation else 'N/A'}\n"
        f"Approval Status: {state.get('approval_status')}\n"
        f"Action Result: {action_result}\n"
        f"Retry Count: {state.get('retry_count', 0)}\n"
        f"Fallback Used: {state.get('fallback_used')}\n"
        f"Computed Containment Status: {containment_status}"
    )

    if quota_is_exhausted():
        return {"incident_report": _fallback_report(state, incident_id, containment_status)}

    try:
        llm = ChatGoogleGenerativeAI(
            model=LLM_MODEL,
            temperature=LLM_TEMPERATURE,
            request_timeout=LLM_REQUEST_TIMEOUT_SECONDS,
            retries=0,
        ).with_structured_output(IncidentReport)

        report: IncidentReport = llm.invoke([
            SystemMessage(content=REPORTING_SYSTEM_PROMPT),
            HumanMessage(content=user_message),
        ])
        # Lock deterministic facts so LLM output cannot drift from real execution state
        report = report.model_copy(
            update={
                "incident_id": incident_id,
                "containment_status": containment_status,
            }
        )
        return {"incident_report": report}
    except Exception as exc:
        note_llm_failure(exc)
        return {"incident_report": _fallback_report(state, incident_id, containment_status)}
