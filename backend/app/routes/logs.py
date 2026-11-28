"""Routes for network logs."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Detection
from app.database.schemas import LogEventIn, LogEventOut
from app.detection.rules import run_all_rules
from app.services.log_service import get_logs, save_log

router = APIRouter()


@router.post("", response_model=dict[str, list[int]])
def create_logs(
    log_or_logs: LogEventIn | list[LogEventIn],
    db: Session = Depends(get_db),
) -> dict[str, list[int]]:
    """Save one log event or a list of events and return their IDs."""
    events = log_or_logs if isinstance(log_or_logs, list) else [log_or_logs]
    saved_logs = []
    for log in events:
        saved_log = save_log(db, log)
        detections = run_all_rules(db, saved_log)
        for detection in detections:
            db.add(
                Detection(
                    event_id=saved_log.id,
                    ip=saved_log.ip,
                    **detection,
                )
            )
        if detections:
            db.commit()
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
