"""Database helpers for incident records and their action audit rows."""

import json
from datetime import datetime

from sqlalchemy.orm import Session

from app.database.models import ActionLog, Detection, Incident

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _get_value(detection: Detection | dict, name: str):
    if isinstance(detection, dict):
        return detection[name]
    return getattr(detection, name)


def _resolve_incident(db: Session, id_or_code: int | str) -> Incident | None:
    if isinstance(id_or_code, int) or str(id_or_code).isdigit():
        return db.query(Incident).filter(Incident.id == int(id_or_code)).first()
    return db.query(Incident).filter(Incident.code == str(id_or_code)).first()


def create_incident_from_detection(db: Session, detection: Detection | dict) -> Incident:
    """Create one incident per event, retaining the highest-scoring detection."""
    event_id = int(_get_value(detection, "event_id"))
    detection_id = _get_value(detection, "id")
    incident = db.query(Incident).filter(Incident.event_id == event_id).first()
    score = float(_get_value(detection, "score"))

    if incident is None:
        incident = Incident(
            code=f"inc_{event_id}",
            event_id=event_id,
            detection_id=detection_id,
            ip=_get_value(detection, "ip"),
            attack_type=_get_value(detection, "attack_type"),
            severity=_get_value(detection, "severity"),
            score=score,
            status="open",
        )
        db.add(incident)
    elif score > incident.score or (
        score == incident.score
        and SEVERITY_RANK.get(_get_value(detection, "severity"), 0)
        > SEVERITY_RANK.get(incident.severity, 0)
    ):
        incident.detection_id = detection_id
        incident.ip = _get_value(detection, "ip")
        incident.attack_type = _get_value(detection, "attack_type")
        incident.severity = _get_value(detection, "severity")
        incident.score = score
        incident.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(incident)
    return incident


def get_incident(db: Session, id_or_code: int | str) -> Incident | None:
    """Find an incident using its integer row ID or `inc_<event_id>` code."""
    return _resolve_incident(db, id_or_code)


def list_incidents(
    db: Session,
    status: str | None = None,
    attack_type: str | None = None,
    ip: str | None = None,
    source: str | None = None,
    limit: int = 100,
) -> list[Incident]:
    """Return newest incidents, optionally filtered by their fields."""
    query = db.query(Incident)
    if status is not None:
        query = query.filter(Incident.status == status)
    if attack_type is not None:
        query = query.filter(Incident.attack_type == attack_type)
    if ip is not None:
        query = query.filter(Incident.ip == ip)
    if source is not None:
        query = query.join(Detection, Incident.detection_id == Detection.id).filter(Detection.source == source)
    return query.order_by(Incident.id.desc()).limit(limit).all()


def update_incident(
    db: Session,
    id_or_code: int | str,
    fields: dict | object,
) -> Incident | None:
    """Apply the supplied incident fields and update its timestamp."""
    incident = _resolve_incident(db, id_or_code)
    if incident is None:
        return None
    if hasattr(fields, "model_dump"):
        values = fields.model_dump(exclude_unset=True)
    else:
        values = dict(fields)
    allowed = {"action", "action_reason", "approval", "status", "verified"}
    for name, value in values.items():
        if name in allowed:
            setattr(incident, name, value)
    incident.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(incident)
    return incident


def add_action_log(
    db: Session,
    incident_id: int | str,
    tool: str,
    input: dict | str,
    result: dict,
) -> ActionLog:
    """Persist one action call and its returned status and message."""
    input_text = input if isinstance(input, str) else json.dumps(input)
    result_status = str(result.get("status", "unknown"))
    result_message = str(result.get("message", ""))
    row = ActionLog(
        incident_id=str(incident_id),
        tool=tool,
        input=input_text,
        result_status=result_status,
        result_message=result_message,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row
