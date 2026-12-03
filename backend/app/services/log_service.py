"""Database operations for network logs."""

from datetime import datetime

from sqlalchemy.orm import Session

from app.database.models import LogEvent
from app.database.schemas import LogEventIn


def save_log(db: Session, log: LogEventIn) -> LogEvent:
    """Save one validated log event and return its database record."""
    db_log = LogEvent(**log.model_dump())
    db.add(db_log)
    db.commit()
    db.refresh(db_log)
    return db_log


def get_logs(db: Session, limit: int, ip: str | None = None) -> list[LogEvent]:
    """Return the newest logs, optionally filtered by IP address."""
    query = db.query(LogEvent)
    if ip is not None:
        query = query.filter(LogEvent.ip == ip)
    return query.order_by(LogEvent.id.desc()).limit(limit).all()


def get_ip_window(db: Session, ip: str, up_to_time: datetime, n: int) -> list[LogEvent]:
    """Return up to ``n`` logs for one IP, oldest first, through the given time."""
    recent = (
        db.query(LogEvent)
        .filter(LogEvent.ip == ip, LogEvent.time <= up_to_time)
        .order_by(LogEvent.time.desc(), LogEvent.id.desc())
        .limit(max(0, n))
        .all()
    )
    return list(reversed(recent))
