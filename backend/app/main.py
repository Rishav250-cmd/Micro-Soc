"""FastAPI application entry point for the MicroSOC backend."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routes import approvals, detections, incidents, logs

app = FastAPI(title="MicroSOC API")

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


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return a simple status response for health checks."""
    return {"status": "ok"}
