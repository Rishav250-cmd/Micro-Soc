"""Incident listing, statistics, updates, and dashboard seed data."""

import json
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import ActionLog, Detection, Incident, LogEvent
from app.database.schemas import IncidentOut, IncidentUpdate
from app.services.incident_service import (
    create_incident_from_detection,
    get_incident,
    list_incidents,
    update_incident,
)

router = APIRouter()


def incident_view(incident: Incident, include_action_logs: bool = False, db: Session | None = None) -> dict:
    """Build the shared incident response shape for API responses."""
    result = {
        "id": incident.id,
        "incident_id": incident.code,
        "code": incident.code,
        "event_id": incident.event_id,
        "detection_id": incident.detection_id,
        "ip": incident.ip,
        "attack_type": incident.attack_type,
        "severity": incident.severity,
        "score": incident.score,
        "status": incident.status,
        "action": incident.action,
        "action_reason": incident.action_reason,
        "approval": incident.approval,
        "verified": incident.verified,
        "action_result": incident.action_result,
        "ml_score": incident.ml_score,
        "ml_label": incident.ml_label,
        "source": incident.source,
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
    }
    if include_action_logs and db is not None:
        rows = (
            db.query(ActionLog)
            .filter(ActionLog.incident_id == incident.code)
            .order_by(ActionLog.id.asc())
            .all()
        )
        result["action_logs"] = [
            {
                "id": row.id,
                "tool": row.tool,
                "input": _parse_json(row.input),
                "result_status": row.result_status,
                "result_message": row.result_message,
                "created_at": row.created_at,
            }
            for row in rows
        ]
    return result


def _parse_json(value: str):
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return value


@router.get("", response_model=list[IncidentOut])
def read_incidents(
    status: str | None = None,
    attack_type: str | None = None,
    ip: str | None = None,
    source: Literal["rule", "ml"] | None = None,
    limit: int = Query(default=100, ge=1),
    db: Session = Depends(get_db),
) -> list[Incident]:
    return list_incidents(db, status=status, attack_type=attack_type, ip=ip, source=source, limit=limit)


@router.get("/stats")
def incident_stats(db: Session = Depends(get_db)) -> dict:
    """Return incident counts grouped by status, attack type, and severity."""
    def counts_by(column) -> dict[str, int]:
        rows = db.query(column, func.count(Incident.id)).group_by(column).all()
        return {str(key): count for key, count in rows}

    return {
        "by_status": counts_by(Incident.status),
        "by_attack_type": counts_by(Incident.attack_type),
        "by_severity": counts_by(Incident.severity),
        "by_source": _incident_counts_by_source(db),
        "avg_ml_score": _average_ml_score(db),
    }


def _incident_counts_by_source(db: Session) -> dict[str, int]:
    counts = {source: 0 for source in ("rule", "ml")}
    rows = (
        db.query(Detection.source, func.count(Incident.id))
        .join(Incident, Incident.detection_id == Detection.id)
        .group_by(Detection.source)
        .all()
    )
    for source, count in rows:
        if source in counts:
            counts[source] = count
    return counts


def _average_ml_score(db: Session) -> float | None:
    value = (
        db.query(func.avg(Detection.ml_score))
        .join(Incident, Incident.detection_id == Detection.id)
        .filter(Detection.source == "ml")
        .scalar()
    )
    return round(float(value), 4) if value is not None else None


@router.post("/seed")
def seed_incidents(db: Session = Depends(get_db)) -> dict:
    """Create five fake incidents for Trisha's dashboard."""
    samples = [
        ("sqli", "high", 0.91, "SQL injection pattern matched."),
        ("xss", "high", 0.95, "Script tag pattern matched."),
        ("brute_force", "high", 0.90, "Repeated login failures detected."),
        ("traffic_spike", "medium", 0.82, "Request volume exceeded the threshold."),
        ("sqli", "critical", 0.99, "DROP TABLE pattern matched."),
    ]
    created = []
    for index, (attack_type, severity, score, reason) in enumerate(samples, start=1):
        event = LogEvent(
            time=datetime.utcnow(),
            ip=f"198.51.100.{index}",
            method="GET",
            url="/dashboard-seed",
            status=200,
            payload=reason,
        )
        db.add(event)
        db.flush()
        detection = Detection(
            event_id=event.id,
            ip=event.ip,
            attack_type=attack_type,
            severity=severity,
            score=score,
            reason=reason,
        )
        db.add(detection)
        db.flush()
        created.append(create_incident_from_detection(db, detection))

    return {"ids": [item.id for item in created], "codes": [item.code for item in created]}


@router.get("/{id_or_code}")
def read_incident(id_or_code: str, db: Session = Depends(get_db)) -> dict:
    incident = get_incident(db, id_or_code)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_view(incident, include_action_logs=True, db=db)


@router.patch("/{id_or_code}", response_model=IncidentOut)
def patch_incident(
    id_or_code: str,
    fields: IncidentUpdate,
    db: Session = Depends(get_db),
) -> Incident:
    incident = update_incident(db, id_or_code, fields)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident
