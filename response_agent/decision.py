import httpx
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from response_agent.config import (
    LLM_MODEL,
    LLM_TEMPERATURE,
    HIGH_IMPACT_ACTIONS,
    INVESTIGATION_API_URL,
    USE_MOCK_INVESTIGATION,
)
from response_agent.schemas import Recommendation
from response_agent.state import AgentState
from response_agent.prompts import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE


def investigate_node(state: AgentState) -> dict:
    """Fetch deeper threat explanation from Trisha's Investigation Agent."""
    detection = state["detection"]

    if USE_MOCK_INVESTIGATION:
        notes = (
            f"[MOCK Investigation] Confirmed {detection.attack_type} pattern from "
            f"{detection.ip} (confidence {detection.score}). Evidence: {detection.reason}"
        )
        return {"investigation_notes": notes}

    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(INVESTIGATION_API_URL, json=detection.model_dump())
            resp.raise_for_status()
            data = resp.json()
            notes = data.get("explanation") or data.get("reason") or str(data)
            return {"investigation_notes": notes}
    except Exception as e:
        # Resilience: proceed with detection reason if Investigation Agent is unreachable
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