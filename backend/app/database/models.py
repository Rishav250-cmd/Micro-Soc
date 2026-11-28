"""SQLAlchemy tables used by the MicroSOC backend."""

from datetime import datetime

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database.db import Base


class LogEvent(Base):
    """A network log event submitted to MicroSOC."""

    __tablename__ = "log_events"

    id = Column(Integer, primary_key=True, index=True)
    time = Column(DateTime, nullable=False)
    ip = Column(String, nullable=False)
    method = Column(String, nullable=False)
    url = Column(String, nullable=False)
    status = Column(Integer, nullable=False)
    payload = Column(Text, nullable=False)
    label = Column(String, nullable=True)

    detections = relationship("Detection", back_populates="event")


class Detection(Base):
    """A detection associated with a network log event."""

    __tablename__ = "detections"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("log_events.id"), nullable=False)
    ip = Column(String, nullable=False)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    score = Column(Float, nullable=False)
    reason = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    event = relationship("LogEvent", back_populates="detections")
