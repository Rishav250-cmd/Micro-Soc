"""Machine learning service health route."""

from datetime import datetime, timezone

import httpx
from fastapi import APIRouter

from app.config import ML_ENABLED, ML_MODE, ML_THRESHOLD, ML_URL

router = APIRouter()


@router.get("/status")
def ml_status() -> dict:
    """Report configured ML settings and check service health without raising."""
    try:
        response = httpx.get(f"{ML_URL}/health", timeout=1.0)
        reachable = response.is_success
    except Exception:
        reachable = False

    return {
        "enabled": ML_ENABLED,
        "reachable": reachable,
        "url": ML_URL,
        "mode": ML_MODE,
        "threshold": ML_THRESHOLD,
        "last_checked": datetime.now(timezone.utc).isoformat(),
    }
