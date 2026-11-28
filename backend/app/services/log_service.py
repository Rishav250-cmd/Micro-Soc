"""Database operations for network logs."""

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
