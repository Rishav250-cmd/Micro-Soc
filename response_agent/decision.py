import sys
from pathlib import Path

from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from response_agent.config import (
    LLM_MODEL,
    LLM_TEMPERATURE,
    HIGH_IMPACT_ACTIONS,
    USE_MOCK_INVESTIGATION,
)
from response_agent.schemas import Recommendation
from response_agent.state import AgentState
from response_agent.prompts import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE

# Ensure repo root is importable so `from investigation.api import get_investigation` works
REPO_ROOT = str(Path(__file__).resolve().parents[1])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# Map Rishav's backend / test attack_type values -> Trisha's Investigation Literal values
INVESTIGATION_ATTACK_MAP = {
    "sqli": "sqli",
    "sql_injection": "sqli",
    "sql injection": "sqli",
    "xss": "xss",
    "brute_force": "brute_force",
    "brute force": "brute_force",
    "traffic_spike": "traffic_spike",
    "traffic spike": "traffic_spike",
}


def investigate_node(state: AgentState) -> dict:
    """Fetch deeper threat explanation from Trisha's Investigation Agent."""
    detection = state["detection"]

    if USE_MOCK_INVESTIGATION:
        notes = (
            f"[MOCK Investigation] Confirmed {detection.attack_type} pattern from "
            f"{detection.ip} (confidence {detection.score}). Evidence: {detection.reason}"
        )
        return {"investigation_notes": notes}

    normalized_attack = INVESTIGATION_ATTACK_MAP.get(detection.attack_type.strip().lower())
    if not normalized_attack:
        return {
            "investigation_notes": (
                f"Investigation skipped for unsupported attack_type '{detection.attack_type}'. "
                f"Using raw detection reason: {detection.reason}"
            )
        }

    try:
        from investigation.api import get_investigation

        payload = detection.model_dump()
        payload["attack_type"] = normalized_attack

        report = get_investigation(payload)
        evidence_text = "; ".join(report.get("evidence") or []) or "None"
        notes = (
            f"Risk Level: {report.get('risk_level')} | "
            f"Source: {report.get('source')} | "
            f"Explanation: {report.get('explanation')} | "
            f"Evidence: {evidence_text} | "
            f"Recommended Focus: {report.get('recommended_focus')}"
        )
        return {"investigation_notes": notes}
    except Exception as e:
        return {
            "investigation_notes": f"Investigation service unavailable ({e}). Using raw detection reason."
        }


def _get_llm():
    llm = ChatGoogleGenerativeAI(
        model=LLM_MODEL,
        temperature=LLM_TEMPERATURE,
    )
    return llm.with_structured_output(Recommendation)


def decision_node(state: AgentState) -> dict:
    detection = state["detection"]
    investigation_notes = state.get("investigation_notes") or "No additional analysis."
    structured_llm = _get_llm()

    user_message = USER_PROMPT_TEMPLATE.format(
        event_id=detection.event_id,
        ip=detection.ip,
        attack_type=detection.attack_type,
        severity=detection.severity,
        score=detection.score,
        reason=detection.reason,
        investigation_notes=investigation_notes,
    )

    risk = state.get("risk_assessment")
    if risk is not None:
        user_message += (
            f"\n\nRisk Assessment Agent Output:\n"
            f"- Risk Level: {risk.risk_level} (score: {risk.risk_score:.2f})\n"
            f"- False Positive Likelihood: {risk.false_positive_likelihood}\n"
            f"- Urgency: {risk.recommended_urgency}\n"
            f"- Impact Summary: {risk.impact_summary}"
        )

    recommendation: Recommendation = structured_llm.invoke([
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=user_message),
    ])

    if recommendation.action in HIGH_IMPACT_ACTIONS:
        recommendation.needs_approval = True

    approval_status = "pending" if recommendation.needs_approval else "not_required"

    return {
        "recommendation": recommendation,
        "approval_status": approval_status,
    }