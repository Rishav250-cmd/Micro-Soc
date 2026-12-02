"""Routes for network logs."""

import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from app.config import AGENT_MAX_RUNS, AUTO_RUN_AGENT, ML_MODE
from app.database.db import SessionLocal, get_db
from app.database.models import BlockedIP, Detection, Incident, LogEvent, RateLimitedIP
from app.database.schemas import LogEventIn, LogEventOut
from app.detection.classifier import combine, get_ml_result
from app.detection.rules import run_all_rules
from app.services.log_service import get_ip_window, get_logs, save_log
from app.services.agent_runner import run_agent_for_detection
from app.services.incident_service import create_incident_from_detection

router = APIRouter()
ML_WINDOW_SIZE = 3
logger = logging.getLogger(__name__)


def _run_agent_for_event(event_id: int) -> None:
    """Run the agent against the highest-priority detection saved for an event."""
    with SessionLocal() as db:
        incident = db.query(Incident).filter(Incident.event_id == event_id).first()
        if incident is None:
            return
        detection_id = incident.detection_id
    run_agent_for_detection(detection_id)


def _process_ml_log(event_id: int, allow_agent: bool = False) -> None:
    """Classify a saved log after the intake response has been sent."""
    run_agent = False
    try:
        with SessionLocal() as db:
            log = db.query(LogEvent).filter(LogEvent.id == event_id).first()
            if log is None or log.blocked:
                return

            # get_ml_result applies the configured 2-second HTTP timeout.
            if ML_MODE == "stateless":
                ml_input = [
                    {
                        "time": item.time.isoformat(),
                        "ip": item.ip,
                        "method": item.method,
                        "url": item.url,
                        "status": item.status,
                        "payload": item.payload,
                    }
                    for item in get_ip_window(db, log.ip, log.time, ML_WINDOW_SIZE)
                ]
            else:
                ml_input = {
                    "time": log.time.isoformat(),
                    "ip": log.ip,
                    "method": log.method,
                    "url": log.url,
                    "status": log.status,
                    "payload": log.payload,
                }
            ml_result = get_ml_result(ml_input)
            existing = db.query(Detection).filter(Detection.event_id == event_id).first()
            rule_detections = []
            if existing is not None:
                rule_detections.append({
                    "attack_type": existing.attack_type,
                    "severity": existing.severity,
                    "score": existing.score,
                    "reason": existing.reason,
                })
            data = combine(rule_detections, ml_result)
            incident = None

            if data is not None:
                if existing is None:
                    existing = Detection(event_id=event_id, ip=log.ip, **data)
                    db.add(existing)
                    db.flush()
                else:
                    for field in ("attack_type", "severity", "score", "reason", "ml_score", "ml_label", "source"):
                        setattr(existing, field, data[field])
                incident = create_incident_from_detection(db, existing)

            run_agent = bool(
                allow_agent
                and incident is not None
                and incident.status == "open"
                and not incident.agent_started
                and incident.action_result is None
            )
    except Exception as exc:
        # Log intake has already completed, so ML errors stay isolated.
        logger.warning("Background ML processing failed for log %s: %s", event_id, exc)
        return

    if run_agent:
        _run_agent_for_event(event_id)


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
        rule_results = run_all_rules(db, saved_log)
        rule_detection = combine(rule_results, {"available": False})
        allow_ml_agent = not rule_results and AUTO_RUN_AGENT and agent_runs_scheduled < AGENT_MAX_RUNS
        if allow_ml_agent:
            # Reserve one automatic run in case ML creates an incident.
            agent_runs_scheduled += 1
        background_tasks.add_task(_process_ml_log, saved_log.id, allow_ml_agent)
        if rule_detection is not None:
            db_detection = Detection(event_id=saved_log.id, ip=saved_log.ip, **rule_detection)
            db.add(db_detection)
            db.flush()
            incident = create_incident_from_detection(db, db_detection)
            db.commit()
            if (
                AUTO_RUN_AGENT
                and agent_runs_scheduled < AGENT_MAX_RUNS
                and incident is not None
                and incident.status == "open"
                and not incident.agent_started
                and incident.action_result is None
            ):
                background_tasks.add_task(_run_agent_for_event, saved_log.id)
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
