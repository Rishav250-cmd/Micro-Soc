"""Run Vaibhav's response agent once for a saved incident."""

import logging
import ipaddress

from app.agent_bridge import ensure_repository_root_on_path
from app.database.db import SessionLocal
from app.database.models import Detection, Incident
from app.services.incident_service import add_action_log

logger = logging.getLogger(__name__)


def run_agent_for_detection(detection) -> dict:
    """Run the agent using a Detection row (or its integer database ID).

    This is a plain function so FastAPI can run it in a worker thread. The
    agent's approval resume may call the backend's HTTP tools synchronously.
    """
    with SessionLocal() as db:
        if isinstance(detection, int):
            saved_detection = db.query(Detection).filter(Detection.id == detection).first()
        elif isinstance(detection, dict):
            # Backward-compatible path for existing callers; reload the saved row.
            event_id = detection.get("event_id")
            saved_detection = (
                db.query(Detection)
                .filter(Detection.event_id == int(event_id))
                .order_by(Detection.score.desc())
                .first()
            )
        else:
            detection_id = getattr(detection, "id", None)
            saved_detection = db.query(Detection).filter(Detection.id == detection_id).first()

        if saved_detection is None:
            logger.error("Cannot run response agent: detection row was not found (%r)", detection)
            return {"status": "failed", "message": "Detection not found"}

        # Construct the exact data contract from the persisted Detection row.
        detection_data = {
            "event_id": str(saved_detection.event_id),
            "ip": saved_detection.ip,
            "attack_type": saved_detection.attack_type,
            "severity": saved_detection.severity,
            "score": saved_detection.score,
            "reason": saved_detection.reason,
        }
        expected_code = f"inc_{detection_data['event_id']}"
        incident = db.query(Incident).filter(Incident.code == expected_code).first()
        if incident is None:
            return {"status": "failed", "message": "Incident not found"}

        # Claim the incident before invoking the agent so duplicate queued tasks
        # and manual requests cannot start a second run.
        claimed = (
            db.query(Incident)
            .filter(
                Incident.code == expected_code,
                Incident.agent_started.is_(False),
                Incident.action_result.is_(None),
                Incident.status == "open",
            )
            .update({Incident.agent_started: True}, synchronize_session=False)
        )
        db.commit()
        if claimed != 1:
            return {"status": "skipped", "message": "Agent already ran or incident is not open"}

    try:
        ensure_repository_root_on_path()
        from response_agent.agent import process_detection

        result = process_detection(detection_data)
        if not isinstance(result, dict):
            raise TypeError("process_detection must return a dictionary")

        # The top-level ID is authoritative. A recommendation may carry stale
        # metadata, so report a mismatch and continue with the top-level value.
        incident_code = str(result.get("incident_id") or expected_code)
        recommendation = result.get("recommendation") or {}
        recommendation_code = recommendation.get("incident_id")
        if recommendation_code and recommendation_code != incident_code:
            logger.warning(
                "Response agent incident ID mismatch: top-level=%s recommendation=%s; using top-level",
                incident_code,
                recommendation_code,
            )
        action_result = result.get("action_result")
        with SessionLocal() as db:
            incident = db.query(Incident).filter(Incident.code == incident_code).first()
            if incident is None:
                logger.error("Response agent returned unknown incident_id %s", incident_code)
                # Keep the result attached to the incident belonging to this event.
                incident = db.query(Incident).filter(Incident.code == expected_code).first()
            if incident is None:
                return {"status": "failed", "message": "Incident not found"}

            incident.action = recommendation.get("action")
            incident.action_reason = recommendation.get("reason", detection_data["reason"])
            incident.approval = result.get("approval_status", "not_required")
            if result.get("paused_for_approval") is True:
                incident.approval = "pending"
                incident.status = "pending_approval"
            elif isinstance(action_result, dict) and action_result.get("status") == "pending_approval":
                proposed_action = recommendation.get("action")
                incident.action = proposed_action
                incident.approval = "pending"
                incident.status = "pending_approval"
                incident.action_result = {
                    "status": "awaiting_approval",
                    "source": "backend_fallback",
                    "requested_action": proposed_action,
                    "message": "Analyst review is required before this action.",
                }
                incident.action_reason = recommendation.get("reason", detection_data["reason"])
            else:
                incident.action_result = action_result
                incident.status = (
                    "executed"
                    if isinstance(action_result, dict) and action_result.get("status") == "success"
                    else "failed"
                )
            db.commit()
        return result
    except Exception as exc:
        logger.exception("Response agent failed for %s", expected_code)
        try:
            with SessionLocal() as db:
                incident = db.query(Incident).filter(Incident.code == expected_code).first()
                if incident is not None:
                    try:
                        ipaddress.ip_address(detection_data["ip"])
                        valid_source_ip = True
                    except ValueError:
                        valid_source_ip = False
                    if (
                        valid_source_ip
                        and detection_data["severity"] in {"high", "critical"}
                        and detection_data["score"] >= 0.8
                    ):
                        incident.action = "block_ip"
                        incident.approval = "pending"
                        incident.status = "pending_approval"
                        incident.action_result = {
                            "status": "awaiting_approval",
                            "source": "backend_fallback",
                            "message": "Analyst review is required before this fallback action.",
                        }
                        incident.action_reason = (
                            "The response agent could not complete its recommendation. "
                            f"Review the proposed IP block. Agent error: {exc}"
                        )
                    else:
                        incident.status = "failed"
                        incident.action_result = {"status": "failed", "message": str(exc)}
                        incident.action_reason = f"Response agent failed: {exc}"
                    db.commit()
                    add_action_log(
                        db,
                        expected_code,
                        "agent",
                        detection_data,
                        {"status": "failed", "message": str(exc)},
                    )
        except Exception:
            logger.exception("Could not save response agent failure for %s", expected_code)
        return {"status": "failed", "message": str(exc)}
