"""Routes for network logs."""

import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from app.config import AGENT_MAX_RUNS, AUTO_RUN_AGENT, ML_THRESHOLD
from app.database.db import SessionLocal, get_db
from app.database.models import BlockedIP, Detection, Incident, LogEvent, RateLimitedIP
from app.database.schemas import LogEventIn, LogEventOut
from app.detection.classifier import get_ml_result
from app.detection.rules import run_all_rules
from app.services.log_service import get_logs, save_log
from app.services.agent_runner import run_agent_for_detection
from app.services.incident_service import SEVERITY_RANK, create_incident_from_detection

router = APIRouter()
ML_WINDOW_SIZE = 3
logger = logging.getLogger(__name__)


def _recent_ip_window(db: Session, log: LogEvent) -> list[dict]:
    """Return the newest three logs for this IP in chronological order."""
    recent = (
        db.query(LogEvent)
        .filter(LogEvent.ip == log.ip)
        .order_by(LogEvent.time.desc(), LogEvent.id.desc())
        .limit(ML_WINDOW_SIZE)
        .all()
    )
    return [
        {
            "time": item.time.isoformat(),
            "ip": item.ip,
            "method": item.method,
            "url": item.url,
            "status": item.status,
            "payload": item.payload,
        }
        for item in reversed(recent)
    ]


def _combine_detections(rule_results: list[dict], ml_result: dict) -> list[dict]:
    """Keep rule detections and add thresholded LSTM detections; merge duplicates."""
    combined = []
    for result in rule_results:
        combined.append({**result, "source": "rules"})

    if (
        ml_result.get("available")
        and ml_result.get("ml_label") != "normal"
        and ml_result.get("ml_score", 0.0) >= ML_THRESHOLD
    ):
        severity_by_label = {
            "sqli": "high",
            "xss": "high",
            "brute_force": "medium",
            "traffic_spike": "medium",
        }
        combined.append({
            "attack_type": ml_result["ml_label"],
            "severity": severity_by_label.get(ml_result["ml_label"], "medium"),
            "score": ml_result["ml_score"],
            "reason": ml_result.get("reason", "LSTM detected an anomaly"),
            "source": "lstm",
        })

    merged = {}
    for result in combined:
        attack_type = result["attack_type"]
        existing = merged.get(attack_type)
        if existing is None:
            merged[attack_type] = result
            continue

        sources = {existing["source"], result["source"]}
        existing["source"] = "hybrid" if len(sources) > 1 else existing["source"]
        existing["reason"] = f"{existing['reason']} | {result['reason']}"
        if result["score"] > existing["score"]:
            existing["score"] = result["score"]
        if SEVERITY_RANK.get(result["severity"], 0) > SEVERITY_RANK.get(existing["severity"], 0):
            existing["severity"] = result["severity"]

    return list(merged.values())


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
            ml_result = get_ml_result(_recent_ip_window(db, log))
            ml_detections = _combine_detections([], ml_result)
            incident = None

            for data in ml_detections:
                detection = (
                    db.query(Detection)
                    .filter(
                        Detection.event_id == event_id,
                        Detection.attack_type == data["attack_type"],
                    )
                    .first()
                )
                if detection is not None:
                    if detection.source == "rules":
                        detection.source = "hybrid"
                    detection.reason = f"{detection.reason} | {data['reason']}"
                    if data["score"] > detection.score:
                        detection.score = data["score"]
                    if SEVERITY_RANK.get(data["severity"], 0) > SEVERITY_RANK.get(detection.severity, 0):
                        detection.severity = data["severity"]
                else:
                    detection = Detection(event_id=event_id, ip=log.ip, **data)
                    db.add(detection)
                    db.flush()

                incident = create_incident_from_detection(db, detection)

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
        allow_ml_agent = not rule_results and AUTO_RUN_AGENT and agent_runs_scheduled < AGENT_MAX_RUNS
        if allow_ml_agent:
            # Reserve one automatic run in case ML creates an incident.
            agent_runs_scheduled += 1
        background_tasks.add_task(_process_ml_log, saved_log.id, allow_ml_agent)
        detections = _combine_detections(rule_results, {"available": False})
        if detections:
            incident = None
            for detection_data in detections:
                db_detection = Detection(
                    event_id=saved_log.id,
                    ip=saved_log.ip,
                    **detection_data,
                )
                db.add(db_detection)
                db.flush()
                # Repeated detections for this event update the same incident;
                # the service keeps the highest score and its severity.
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
