"""FastAPI application entry point for the MicroSOC backend."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.database import models
from app.database.db import Base, engine, ensure_log_status_columns
from app.routes import approvals, detections, incidents, logs
from app.routes import mcp_tools
from app.database.db import get_db
from app.database.models import BlockedIP
from app.services.tool_service import generate_report
from app.mcp_server import mcp


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    ensure_log_status_columns()
    async with mcp.session_manager.run():
        yield

app = FastAPI(title="MicroSOC API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(logs.router, prefix="/logs", tags=["logs"])
app.include_router(detections.router, prefix="/detections", tags=["detections"])
app.include_router(incidents.router, prefix="/incidents", tags=["incidents"])
app.include_router(approvals.router, prefix="/approvals", tags=["approvals"])
app.include_router(mcp_tools.router, prefix="/mcp/tools", tags=["tools"])
app.mount("/mcp/sdk", mcp.streamable_http_app(streamable_http_path="/"))


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return a simple status response for health checks."""
    return {"status": "ok"}


@app.get("/report")
def report(db: Session = Depends(get_db)) -> dict:
    """Generate the backend-only incident summary."""
    return generate_report(db)


@app.get("/blocked-ips")
def blocked_ips(db: Session = Depends(get_db)) -> list[dict]:
    """List IPs blocked by an approved response action."""
    return [
        {"ip": item.ip, "incident_id": item.incident_id, "reason": item.reason}
        for item in db.query(BlockedIP).order_by(BlockedIP.id.desc()).all()
    ]
