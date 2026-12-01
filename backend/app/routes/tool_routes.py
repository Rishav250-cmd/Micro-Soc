"""HTTP wrappers for the response agent's action names."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.schemas import ToolRequest
from app.mcp.tools import block_ip, rate_limit_ip, send_alert

router = APIRouter()


@router.post("/alert")
def alert(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return send_alert(db, request.incident_id, request.reason, request.severity).model_dump()


@router.post("/rate_limit")
def rate_limit(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return rate_limit_ip(db, request.ip, request.reason, request.incident_id).model_dump()


@router.post("/block_ip")
def block(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return block_ip(db, request.ip, request.reason, request.incident_id).model_dump()
