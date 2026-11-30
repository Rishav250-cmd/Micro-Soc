from response_agent.schemas import Detection
from response_agent.graph import response_graph


def process_detection(detection_data: dict) -> dict:
    """Validate incoming detection, run the v1 Response Agent, and return Recommendation JSON."""
    detection = Detection(**detection_data)

    initial_state = {
        "detection": detection,
        "recommendation": None,
        "approval_status": "pending",
        "action_result": None,
        "error": None,
    }

    config = {"configurable": {"thread_id": detection.event_id}}
    final_state = response_graph.invoke(initial_state, config=config)

    return final_state["recommendation"].model_dump()