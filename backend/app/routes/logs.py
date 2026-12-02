"""Routes for network logs."""

import logging

import requests
from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from app.config import AGENT_MAX_RUNS, AUTO_RUN_AGENT, ML_API_TIMEOUT_SECONDS, ML_API_URL
from app.database.db import get_db
from app.database.models import BlockedIP, Detection, RateLimitedIP
from app.database.schemas import LogEventIn, LogEventOut
from app.services.log_service import get_logs, save_log
from app.services.agent_runner import run_agent_for_detection
from app.services.incident_service import SEVERITY_RANK, create_incident_from_detection

router = APIRouter()
logger = logging.getLogger(__name__)


def _predict_with_varish_ml(log: LogEventIn) -> dict | None:
    """Use Varish's ML service and its rules; never fall back to backend rules."""
    response = requests.post(
        f"{ML_API_URL}/predict",
        params={"use_rules": "true"},
        json=log.model_dump(mode="json"),
        timeout=ML_API_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict):
        raise ValueError("ML service returned a non-object prediction")

    attack_type = result.get("attack_type")
    if not isinstance(attack_type, str):
        raise ValueError("ML service response is missing attack_type")
    if attack_type == "normal" or result.get("suppressed", False):
        return None

    score = result.get("score")
    if not isinstance(score, (int, float)) or not 0.0 <= score <= 1.0:
        raise ValueError("ML service returned an invalid score")

    return {
        "attack_type": attack_type,
        "severity": result["severity"],
        "score": score,
        "reason": result["reason"],
    }


@router.post("", response_model=dict[str, list[int]])
def create_logs(
    log_or_logs: LogEventIn | list[LogEventIn],
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> dict[str, list[int]]:
    """Save one log event or a list of events and return their IDs."""
    events = log_or_logs if isinstance(log_or_logs, list) else [log_or_logs]
    saved_logs = []
    agent_runs_scheduled = 0
    for log in events:
        blocked = (
            db.query(BlockedIP.id)
            .filter(BlockedIP.ip == log.ip, BlockedIP.active.is_(True))
            .first()
            is not None
        )
        rate_limited = (
            db.query(RateLimitedIP.id)
            .filter(RateLimitedIP.ip == log.ip, RateLimitedIP.active.is_(True))
            .first()
            is not None
        )
        saved_log = save_log(db, log)
        saved_log.blocked = blocked
        saved_log.rate_limited = rate_limited
        if blocked or rate_limited:
            db.commit()
            db.refresh(saved_log)
        if blocked:
            saved_logs.append(saved_log)
            continue
        try:
            ml_detection = _predict_with_varish_ml(log)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            # Preserve log intake during an ML outage. Do not run the backend's
            # separate rules as a fallback.
            logger.warning("Varish ML prediction failed for log %s: %s", saved_log.id, exc)
            ml_detection = None

        detections = [ml_detection] if ml_detection is not None else []
        if detections:
            saved_detections = []
            incident = None
            for detection_data in detections:
                db_detection = Detection(
                    event_id=saved_log.id,
                    ip=saved_log.ip,
                    **detection_data,
                )
                db.add(db_detection)
                db.flush()
                saved_detections.append(db_detection)
                # Repeated detections for this event update the same incident;
                # the service keeps the highest score and its severity.
                incident = create_incident_from_detection(db, db_detection)

            detection = max(
                saved_detections,
                key=lambda item: (item.score, SEVERITY_RANK.get(item.severity, 0)),
            )
            db.commit()
            if (
                AUTO_RUN_AGENT
                and agent_runs_scheduled < AGENT_MAX_RUNS
                and incident is not None
                and incident.status == "open"
                and not incident.agent_started
                and incident.action_result is None
            ):
                background_tasks.add_task(run_agent_for_detection, incident.detection_id)
                agent_runs_scheduled += 1
        saved_logs.append(saved_log)
    return {"ids": [log.id for log in saved_logs]}


@router.get("", response_model=list[LogEventOut])
def read_logs(
    limit: int = Query(default=100, ge=1),
    ip: str | None = None,
    db: Session = Depends(get_db),
) -> list[LogEventOut]:
    """Return recent log events, optionally filtered by IP address."""
    return get_logs(db, limit=limit, ip=ip)
