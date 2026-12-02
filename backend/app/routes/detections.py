"""Routes for attack detections."""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.config import AGENT_MAX_RUNS, AUTO_RUN_AGENT
from app.database.db import get_db
from app.database.models import Detection, Incident, LogEvent
from app.database.schemas import DetectionOut
from app.services.agent_runner import run_agent_for_detection

router = APIRouter()


@router.get("", response_model=list[DetectionOut])
def read_detections(
    attack_type: str | None = None,
    severity: str | None = None,
    ip: str | None = None,
    incident_id: str | None = None,
    source: Literal["rule", "ml", "hybrid"] | None = None,
    limit: int = Query(default=100, ge=1),
    db: Session = Depends(get_db),
) -> list[DetectionOut]:
    """Return recent detections with optional filters."""
    query = db.query(Detection)
    if attack_type is not None:
        query = query.filter(Detection.attack_type == attack_type)
    if severity is not None:
        query = query.filter(Detection.severity == severity)
    if ip is not None:
        query = query.filter(Detection.ip == ip)
    if source is not None:
        query = query.filter(Detection.source == source)
    if incident_id is not None:
        query = query.join(Incident, Incident.event_id == Detection.event_id).filter(Incident.code == incident_id)
    return query.order_by(Detection.id.desc()).limit(limit).all()


@router.post("/seed", response_model=dict[str, list[int]])
def seed_detections(
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> dict[str, list[int]]:
    """Insert five sample detections for early dashboard development."""
    samples = [
        ("sqli", "high", 0.91, "The pattern ' OR 1=1 was found in the URL or payload."),
        ("xss", "high", 0.95, "The pattern '<script>' was found in the URL or payload."),
        ("brute_force", "high", 0.90, "Repeated failed login requests were observed."),
        ("traffic_spike", "high", 0.90, "A high request count was observed from one IP."),
        ("sqli", "critical", 0.99, "The pattern 'DROP TABLE' was found in the URL or payload."),
    ]
    detection_ids = []
    agent_runs_scheduled = 0

    for index, (attack_type, severity, score, reason) in enumerate(samples, start=1):
        event = LogEvent(
            time=datetime.utcnow(),
            ip=f"192.0.2.{index}",
            method="GET",
            url="/sample",
            status=200,
            payload="sample event for seeded detection",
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
        incident_code = f"inc_{event.id}"
        db.add(
            Incident(
                code=incident_code,
                event_id=event.id,
                detection_id=detection.id,
                ip=event.ip,
                attack_type=attack_type,
                severity=severity,
                score=score,
            )
        )
        detection_ids.append(detection.id)
        if AUTO_RUN_AGENT and agent_runs_scheduled < AGENT_MAX_RUNS:
            background_tasks.add_task(run_agent_for_detection, detection.id)
            agent_runs_scheduled += 1

    db.commit()
    return {"ids": detection_ids}


@router.get("/{detection_id}", response_model=DetectionOut)
def read_detection(detection_id: str, db: Session = Depends(get_db)) -> DetectionOut:
    """Return one detection by its database ID or its incident code."""
    query = db.query(Detection)
    if detection_id.startswith("inc_"):
        query = query.join(Incident, Incident.event_id == Detection.event_id).filter(Incident.code == detection_id)
    elif detection_id.isdigit():
        query = query.filter(Detection.id == int(detection_id))
    else:
        raise HTTPException(status_code=404, detail="Detection not found")
    detection = query.first()
    if detection is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return detection
