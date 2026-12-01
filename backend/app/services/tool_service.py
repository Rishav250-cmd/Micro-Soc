"""Backend-only report helpers, separate from the response agent tools."""

from sqlalchemy.orm import Session

from app.database.models import Incident


def generate_report(db: Session) -> dict:
    """Return a compact summary of all incidents for the backend dashboard."""
    incidents = db.query(Incident).order_by(Incident.id.desc()).all()
    return {
        "incident_count": len(incidents),
        "incidents": [
            {
                "incident_id": incident.code,
                "status": incident.status,
                "action": incident.action,
                "action_reason": incident.action_reason,
                "approval": incident.approval,
            }
            for incident in incidents
        ],
    }
