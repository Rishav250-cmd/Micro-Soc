"""Routes for network logs."""

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Detection, Incident
from app.database.schemas import LogEventIn, LogEventOut
from app.detection.rules import run_all_rules
from app.services.log_service import get_logs, save_log
from app.services.agent_service import run_response_agent

router = APIRouter()


@router.post("", response_model=dict[str, list[int]])
def create_logs(
    log_or_logs: LogEventIn | list[LogEventIn],
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> dict[str, list[int]]:
    """Save one log event or a list of events and return their IDs."""
    events = log_or_logs if isinstance(log_or_logs, list) else [log_or_logs]
    saved_logs = []
    for log in events:
        saved_log = save_log(db, log)
        detections = run_all_rules(db, saved_log)
        if detections:
            # One event maps to one incident and the strongest matching rule.
            detection = max(detections, key=lambda candidate: candidate["score"])
            db_detection = Detection(
                event_id=saved_log.id,
                ip=saved_log.ip,
                **detection,
            )
            db.add(db_detection)
            db.flush()
            incident_code = f"inc_{saved_log.id}"
            db.add(
                Incident(
                    code=incident_code,
                    event_id=saved_log.id,
                    detection_id=db_detection.id,
                    status="new",
                )
            )
            db.commit()
            background_tasks.add_task(
                run_response_agent,
                {
                    "event_id": str(saved_log.id),
                    "ip": saved_log.ip,
                    "attack_type": detection["attack_type"],
                    "severity": detection["severity"],
                    "score": detection["score"],
                    "reason": detection["reason"],
                },
            )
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
