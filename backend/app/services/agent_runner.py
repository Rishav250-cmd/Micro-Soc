"""Background-task adapter for Vaibhav's response agent."""

from app.agent_bridge import ensure_repository_root_on_path
from app.database.db import SessionLocal
from app.database.models import Incident
from app.services.incident_service import add_action_log


def _payload(detection) -> dict:
    if isinstance(detection, dict):
        return detection
    return {
        "event_id": str(detection.event_id),
        "ip": detection.ip,
        "attack_type": detection.attack_type,
        "severity": detection.severity,
        "score": detection.score,
        "reason": detection.reason,
    }


def run_agent_for_detection(detection) -> None:
    """Run the agent after incident creation and persist its result safely."""
    detection_data = _payload(detection)
    incident_code = f"inc_{detection_data['event_id']}"
    try:
        ensure_repository_root_on_path()
        from response_agent.agent import process_detection

        result = process_detection(detection_data)
        recommendation = result.get("recommendation") or {}
        action_result = result.get("action_result") or {}
        with SessionLocal() as db:
            incident = db.query(Incident).filter(Incident.code == incident_code).first()
            if incident is None:
                return
            incident.action = recommendation.get("action")
            incident.action_reason = recommendation.get("reason", detection_data["reason"])
            incident.approval = result.get("approval_status", "not_required")
            if result.get("paused_for_approval"):
                incident.approval = "pending"
                incident.status = "pending_approval"
            else:
                incident.status = "failed" if action_result.get("status") == "failed" else "executed"
            db.commit()
    except Exception as exc:
        try:
            with SessionLocal() as db:
                incident = db.query(Incident).filter(Incident.code == incident_code).first()
                if incident is None:
                    return
                incident.status = "failed"
                incident.action_reason = f"Response agent failed: {exc}"
                db.commit()
                add_action_log(
                    db,
                    incident_code,
                    "agent",
                    detection_data,
                    {"status": "failed", "message": str(exc)},
                )
        except Exception:
            # The background task must not propagate an error into the log request.
            return
