from langchain_core.messages import HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI

from response_agent.config import LLM_MODEL, LLM_TEMPERATURE, LLM_REQUEST_TIMEOUT_SECONDS
from response_agent.llm_status import note_llm_failure, quota_is_exhausted
from response_agent.schemas import Detection, RiskAssessment
from response_agent.state import AgentState

RISK_SYSTEM_PROMPT = """You are a senior SOC Risk Assessment Agent.
Evaluate the detection telemetry and investigation findings to produce a calibrated RiskAssessment.
Consider:
- Attack type severity (e.g., SQL Injection / XSS vs. Traffic Spike)
- Confidence score and supporting evidence from the investigation agent
- Likelihood of a false positive
- Potential blast radius and urgency ("routine", "elevated", or "immediate")

IMPORTANT CALIBRATION RULES:
- If the investigation states that no related logs were provided, zero logs were supplied, or investigation was skipped, that ONLY means raw logs were not attached to the request—it is NOT evidence of a false positive.
- Never downgrade a high or critical severity detection with score >= 0.80 to "low" risk or "high" false_positive_likelihood solely because related logs are missing.

Return strictly structured output matching the RiskAssessment schema."""


def _fallback_risk_assessment(detection: Detection, notes: str) -> RiskAssessment:
    if detection.score >= 0.8:
        fp_likelihood = "low"
    elif detection.score >= 0.5:
        fp_likelihood = "medium"
    else:
        fp_likelihood = "high"

    if detection.severity in ("critical", "high") and detection.score >= 0.85:
        urgency = "immediate"
    elif detection.severity in ("medium", "high"):
        urgency = "elevated"
    else:
        urgency = "routine"

    return RiskAssessment(
        risk_level=detection.severity,
        risk_score=detection.score,
        false_positive_likelihood=fp_likelihood,
        impact_summary=(
            f"Potential {detection.attack_type} activity from {detection.ip}. "
            f"Investigation context: {notes}"
        ),
        recommended_urgency=urgency,
    )


def risk_assessment_node(state: AgentState) -> dict:
    """Agent 2: Evaluate risk level, false-positive likelihood, and urgency."""
    detection = state["detection"]
    notes = state.get("investigation_notes") or "No additional analysis."
    if quota_is_exhausted():
        return {"risk_assessment": _fallback_risk_assessment(detection, notes)}

    user_message = (
        f"Event ID: {detection.event_id}\n"
        f"Source IP: {detection.ip}\n"
        f"Attack Type: {detection.attack_type}\n"
        f"Reported Severity: {detection.severity}\n"
        f"Confidence Score: {detection.score}\n"
        f"Detection Reason: {detection.reason}\n"
        f"Investigation Findings: {notes}"
    )

    try:
        llm = ChatGoogleGenerativeAI(
            model=LLM_MODEL,
            temperature=LLM_TEMPERATURE,
            request_timeout=LLM_REQUEST_TIMEOUT_SECONDS,
            retries=0,
        ).with_structured_output(RiskAssessment)

        assessment: RiskAssessment = llm.invoke([
            SystemMessage(content=RISK_SYSTEM_PROMPT),
            HumanMessage(content=user_message),
        ])
        return {"risk_assessment": assessment}
    except Exception as exc:
        note_llm_failure(exc)
        return {"risk_assessment": _fallback_risk_assessment(detection, notes)}
