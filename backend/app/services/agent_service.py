"""Background bridge from newly persisted detections to Vaibhav's agent."""

from app.database.db import SessionLocal
from app.database.models import Incident
from app.agent_bridge import ensure_repository_root_on_path


def run_response_agent(detection_data: dict) -> None:
    """Run the real response agent and persist its recommendation or failure."""
    incident_code = f"inc_{detection_data['event_id']}"
    try:
        ensure_repository_root_on_path()
        from response_agent.agent import process_detection

        result = process_detection(detection_data)
        recommendation = result.get("recommendation") or {}
        with SessionLocal() as db:
            incident = db.query(Incident).filter(Incident.code == incident_code).first()
            if incident is None:
                return
            incident.action = recommendation.get("action")
            incident.action_reason = recommendation.get("reason", detection_data["reason"])
            if result.get("paused_for_approval"):
                incident.approval = "pending"
                incident.status = "pending_approval"
            else:
                action_result = result.get("action_result") or {}
                incident.approval = "not_required"
                incident.status = "failed" if action_result.get("status") == "failed" else "executed"
            db.commit()
    except Exception as exc:
        with SessionLocal() as db:
            incident = db.query(Incident).filter(Incident.code == incident_code).first()
            if incident is not None:
                incident.status = "failed"
                incident.action_reason = f"Response agent failed: {exc}"
                db.commit()
