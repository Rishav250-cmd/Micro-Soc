from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

from response_agent.state import AgentState
from response_agent.decision import investigate_node, decision_node
from response_agent.risk_assessment import risk_assessment_node
from response_agent.approval import approval_node
from response_agent.actions import execute_action_node
from response_agent.retry import retry_and_fallback_node
from response_agent.reporting import reporting_node


def route_after_decision(state: AgentState) -> str:
    if state["recommendation"].needs_approval:
        return "approval"
    return "execute_action"


def route_after_action(state: AgentState) -> str:
    result = state.get("action_result") or {}
    if result.get("status") == "failed":
        return "retry_fallback"
    return "reporting"


def build_graph():
    builder = StateGraph(AgentState)

    builder.add_node("investigate", investigate_node)
    builder.add_node("risk_assessment", risk_assessment_node)
    builder.add_node("decision", decision_node)
    builder.add_node("approval", approval_node)
    builder.add_node("execute_action", execute_action_node)
    builder.add_node("retry_fallback", retry_and_fallback_node)
    builder.add_node("reporting", reporting_node)

    builder.add_edge(START, "investigate")
    builder.add_edge("investigate", "risk_assessment")
    builder.add_edge("risk_assessment", "decision")
    builder.add_conditional_edges(
        "decision",
        route_after_decision,
        {
            "approval": "approval",
            "execute_action": "execute_action",
        },
    )
    builder.add_edge("approval", "execute_action")
    builder.add_conditional_edges(
        "execute_action",
        route_after_action,
        {
            "retry_fallback": "retry_fallback",
            "reporting": "reporting",
        },
    )
    builder.add_edge("retry_fallback", "reporting")
    builder.add_edge("reporting", END)

    checkpointer = MemorySaver()
    return builder.compile(checkpointer=checkpointer)


response_graph = build_graph()