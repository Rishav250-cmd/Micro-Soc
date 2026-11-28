"""Routes for attack detections."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Detection, LogEvent
from app.database.schemas import DetectionOut

router = APIRouter()


@router.get("", response_model=list[DetectionOut])
def read_detections(
    attack_type: str | None = None,
    severity: str | None = None,
    ip: str | None = None,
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
    return query.order_by(Detection.id.desc()).limit(limit).all()


@router.post("/seed", response_model=dict[str, list[int]])
def seed_detections(db: Session = Depends(get_db)) -> dict[str, list[int]]:
    """Insert five sample detections for early dashboard development."""
    samples = [
        ("sql_injection", "high", 0.91, "The pattern ' OR 1=1 was found in the URL or payload."),
        ("xss", "high", 0.95, "The pattern '<script>' was found in the URL or payload."),
        ("brute_force", "high", 0.90, "Repeated failed login requests were observed."),
        ("traffic_spike", "high", 0.90, "A high request count was observed from one IP."),
        ("sql_injection", "critical", 0.99, "The pattern 'DROP TABLE' was found in the URL or payload."),
    ]
    detection_ids = []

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
        detection_ids.append(detection.id)

    db.commit()
    return {"ids": detection_ids}


@router.get("/{detection_id}", response_model=DetectionOut)
def read_detection(detection_id: int, db: Session = Depends(get_db)) -> DetectionOut:
    """Return one detection by its ID."""
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if detection is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return detection
