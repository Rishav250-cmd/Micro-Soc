"""Routes for security incidents, keyed by their stable incident code."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Incident

router = APIRouter()


def incident_view(incident: Incident) -> dict:
    return {
        "incident_id": incident.code,
        "event_id": incident.event_id,
        "detection_id": incident.detection_id,
        "status": incident.status,
        "action": incident.action,
        "reason": incident.reason,
        "needs_approval": incident.needs_approval,
        "approval_decision": incident.approval_decision,
        "reviewer": incident.reviewer,
        "created_at": incident.created_at,
    }


@router.get("")
def read_incidents(db: Session = Depends(get_db)) -> list[dict]:
    return [incident_view(item) for item in db.query(Incident).order_by(Incident.id.desc()).all()]


@router.get("/{incident_id}")
def read_incident(incident_id: str, db: Session = Depends(get_db)) -> dict:
    incident = db.query(Incident).filter(Incident.code == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_view(incident)
