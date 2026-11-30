from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

from response_agent.state import AgentState
from response_agent.decision import decision_node


def build_graph():
    builder = StateGraph(AgentState)

    builder.add_node("decision", decision_node)

    builder.add_edge(START, "decision")
    builder.add_edge("decision", END)

    # Checkpointer is ready for Day 2's human-in-the-loop interrupt/resume
    checkpointer = MemorySaver()
    return builder.compile(checkpointer=checkpointer)


response_graph = build_graph()