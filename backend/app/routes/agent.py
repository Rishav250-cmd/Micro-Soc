"""Manual response-agent execution endpoint."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.models import Incident
from app.services.agent_runner import run_agent_for_detection

router = APIRouter()


@router.post("/run/{incident_code}")
def run_incident_agent(incident_code: str, db: Session = Depends(get_db)) -> dict:
    """Run the response agent once for an incident that has not started."""
    incident = db.query(Incident).filter(Incident.code == incident_code).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if incident.agent_started or incident.action_result is not None:
        raise HTTPException(status_code=409, detail="Response agent has already run for this incident")
    if incident.status != "open":
        raise HTTPException(status_code=409, detail="Only open incidents can be run manually")

    result = run_agent_for_detection(incident.detection_id)
    db.refresh(incident)
    return {
        "incident_id": incident.code,
        "status": incident.status,
        "approval": incident.approval,
        "action": incident.action,
        "action_reason": incident.action_reason,
        "action_result": incident.action_result,
        "result": result,
    }
