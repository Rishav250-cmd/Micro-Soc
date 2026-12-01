"""SQLAlchemy tables used by the MicroSOC backend."""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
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
    incident = relationship("Incident", back_populates="event", uselist=False)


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

    @property
    def incident_code(self) -> str | None:
        return self.event.incident.code if self.event and self.event.incident else None


class Incident(Base):
    """One response workflow for each event that triggered a detection."""

    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String, nullable=False, unique=True, index=True)
    event_id = Column(Integer, ForeignKey("log_events.id"), nullable=False, unique=True)
    detection_id = Column(Integer, ForeignKey("detections.id"), nullable=False)
    status = Column(String, nullable=False, default="new")
    action = Column(String, nullable=True)
    reason = Column(Text, nullable=True)
    needs_approval = Column(Boolean, nullable=False, default=False)
    approval_decision = Column(String, nullable=True)
    reviewer = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    event = relationship("LogEvent", back_populates="incident")
    detection = relationship("Detection")


class BlockedIP(Base):
    """IPs blocked by the backend tool implementation."""

    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    incident_code = Column(String, nullable=False, index=True)
    reason = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class RateLimit(Base):
    """Rate limits applied through the backend tool implementation."""

    __tablename__ = "rate_limits"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, index=True)
    incident_code = Column(String, nullable=False, index=True)
    limit_per_minute = Column(Integer, nullable=False)
    reason = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
