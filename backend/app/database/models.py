"""SQLAlchemy tables used by the MicroSOC backend."""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text, text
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
    blocked = Column(Boolean, nullable=False, default=False)
    rate_limited = Column(Boolean, nullable=False, default=False)
    classification_status = Column(String, nullable=False, default="pending", server_default=text("'pending'"))
    classification_label = Column(String, nullable=True)
    classification_score = Column(Float, nullable=True)
    classification_source = Column(String, nullable=True)
    classification_reason = Column(Text, nullable=True)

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
    ml_score = Column(Float, nullable=True)
    ml_label = Column(String, nullable=True)
    source = Column(String, nullable=False, default="rule", server_default=text("'rule'"))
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
    ip = Column(String, nullable=False)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    score = Column(Float, nullable=False)
    action = Column(String, nullable=True)
    action_reason = Column(Text, nullable=True)
    approval = Column(String, nullable=False, default="not_required")
    status = Column(String, nullable=False, default="open")
    verified = Column(String, nullable=False, default="no")
    action_result = Column(JSON, nullable=True)
    agent_started = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    event = relationship("LogEvent", back_populates="incident")
    detection = relationship("Detection")

    @property
    def source(self) -> str:
        value = self.detection.source if self.detection is not None else None
        if value in {"ml", "lstm"}:
            return "ml"
        return "rule"

    @property
    def ml_score(self) -> float | None:
        return self.detection.ml_score if self.detection is not None else None

    @property
    def ml_label(self) -> str | None:
        return self.detection.ml_label if self.detection is not None else None


class BlockedIP(Base):
    """IPs blocked by the backend tool implementation."""

    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    reason = Column(Text, nullable=False)
    incident_id = Column(String, ForeignKey("incidents.code"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    active = Column(Boolean, nullable=False, default=True)


class RateLimitedIP(Base):
    """IPs with an active rate limit."""

    __tablename__ = "rate_limited_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    limit_per_minute = Column(Integer, nullable=False)
    reason = Column(Text, nullable=False)
    incident_id = Column(String, ForeignKey("incidents.code"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    active = Column(Boolean, nullable=False, default=True)


class ActionLog(Base):
    """Audit trail containing every response tool call and its result."""

    __tablename__ = "action_logs"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, nullable=False, index=True)
    tool = Column(String, nullable=False)
    input = Column(Text, nullable=False)
    result_status = Column(String, nullable=False)
    result_message = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
