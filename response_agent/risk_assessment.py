from response_agent.schemas import Detection, RiskAssessment
from response_agent.state import AgentState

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
    """Assess risk locally so Gemini requests are reserved for response planning."""
    detection = state["detection"]
    notes = state.get("investigation_notes") or "No additional analysis."
    return {"risk_assessment": _fallback_risk_assessment(detection, notes)}
