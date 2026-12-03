"""Routes for network logs."""

import logging
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from app.config import AGENT_MAX_RUNS, AUTO_RUN_AGENT, ML_MODE
from app.database.db import SessionLocal, get_db
from app.database.models import BlockedIP, Detection, Incident, LogEvent, RateLimitedIP
from app.database.schemas import LogEventIn, LogEventOut
from app.detection.classifier import get_ml_result, select_detection
from app.detection.rules import run_all_rules
from app.services.log_service import get_ip_window, get_logs, save_log
from app.services.agent_runner import run_agent_for_detection
from app.services.incident_service import create_incident_from_detection

router = APIRouter()
ML_WINDOW_SIZE = 3
logger = logging.getLogger(__name__)
_agent_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="microsoc-agent")


def _run_agent_for_event(event_id: int) -> None:
    """Run the agent against the highest-priority detection saved for an event."""
    with SessionLocal() as db:
        incident = db.query(Incident).filter(Incident.event_id == event_id).first()
        if incident is None:
            return
        detection_id = incident.detection_id
    run_agent_for_detection(detection_id)


def _mark_classification_failed(event_id: int) -> None:
    """Make background failures visible in the activity feed."""
    with SessionLocal() as db:
        log = db.query(LogEvent).filter(LogEvent.id == event_id).first()
        if log is not None:
            log.classification_status = "failed"
            db.commit()


def _process_ml_log(event_id: int, agent_budget: dict[str, int] | None = None) -> None:
    """Classify a saved log after the intake response has been sent."""
    run_agent = False
    try:
        with SessionLocal() as db:
            log = db.query(LogEvent).filter(LogEvent.id == event_id).first()
            if log is None:
                return
            if log.blocked:
                log.classification_status = "skipped"
                log.classification_reason = "IP is blocked; classification was skipped."
                db.commit()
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
            if ml_result.get("available"):
                # Varish's service chooses its own rule result or its LSTM
                # result. Store that single source without combining it with
                # the backend's independent rule engine.
                data = select_detection([], ml_result)
            else:
                # Keep intake operational when ML is disabled, down, or times out.
                data = select_detection(run_all_rules(db, log), ml_result)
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

            # Store the model's primary output even when it classifies the log
            # as normal and therefore creates no incident row.
            log.classification_status = (
                "complete" if ml_result.get("available") or data is not None else "unavailable"
            )
            log.classification_label = ml_result.get("rule_label") or ml_result.get("ml_label")
            log.classification_score = (
                ml_result.get("rule_score") if ml_result.get("source") == "rule"
                else ml_result.get("ml_score")
            )
            log.classification_source = ml_result.get("source")
            log.classification_reason = ml_result.get("reason")
            if not ml_result.get("available") and data is not None:
                log.classification_label = data.get("attack_type")
                log.classification_score = data.get("score")
                log.classification_source = data.get("source")
                log.classification_reason = data.get("reason")
            db.commit()

            run_agent = bool(
                AUTO_RUN_AGENT
                and incident is not None
                and incident.status == "open"
                and not incident.agent_started
                and incident.action_result is None
                and agent_budget is not None
                and agent_budget["used"] < AGENT_MAX_RUNS
            )
            if run_agent:
                agent_budget["used"] += 1
    except Exception as exc:
        # Log intake has already completed, so ML errors stay isolated.
        logger.warning("Background ML processing failed for log %s: %s", event_id, exc)
        try:
            _mark_classification_failed(event_id)
        except Exception:
            logger.exception("Could not save classification failure for log %s", event_id)
        return

    if run_agent:
        # The response agent can take minutes. Keep it off the serial log
        # classification task path so the rest of a dataset is processed first.
        _agent_executor.submit(_run_agent_for_event, event_id)


@router.post("", response_model=dict[str, list[int]])
def create_logs(
    log_or_logs: LogEventIn | list[LogEventIn],
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> dict[str, list[int]]:
    """Save one log event or a list of events and return their IDs."""
    events = log_or_logs if isinstance(log_or_logs, list) else [log_or_logs]
    saved_logs = []
    agent_budget = {"used": 0}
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
            saved_log.classification_status = "skipped"
            saved_log.classification_reason = "IP is blocked; classification was skipped."
            db.commit()
            saved_logs.append(saved_log)
            continue
        # Background tasks share a request-level budget and spend it only when
        # an incident actually needs an agent run.
        background_tasks.add_task(_process_ml_log, saved_log.id, agent_budget)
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
