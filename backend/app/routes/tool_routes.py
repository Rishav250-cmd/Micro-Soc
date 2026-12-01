"""HTTP wrappers for the response agent's action names."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.db import get_db
from app.database.schemas import ToolRequest
from app.services.tool_service import TOOL_FUNCTIONS

router = APIRouter()


@router.post("/alert")
def alert(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return TOOL_FUNCTIONS["alert"](db, request)


@router.post("/rate_limit")
def rate_limit(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return TOOL_FUNCTIONS["rate_limit"](db, request)


@router.post("/block_ip")
def block(request: ToolRequest, db: Session = Depends(get_db)) -> dict:
    return TOOL_FUNCTIONS["block_ip"](db, request)
