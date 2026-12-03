"""HTTP wrapper for Trisha's Investigation Agent on port 8002."""

from typing import Any
from fastapi import FastAPI
from pydantic import BaseModel, Field

from investigation.api import get_investigation

app = FastAPI(title="MicroSOC Investigation Service")

ATTACK_MAP = {
    "sqli": "sqli",
    "sql_injection": "sqli",
    "sql injection": "sqli",
    "xss": "xss",
    "brute_force": "brute_force",
    "brute force": "brute_force",
    "traffic_spike": "traffic_spike",
    "traffic spike": "traffic_spike",
}


class InvestigateRequest(BaseModel):
    event_id: str | int
    ip: str
    attack_type: str
    severity: str
    score: float = Field(ge=0.0, le=1.0)
    reason: str
    related_logs: list[dict[str, Any]] | None = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/investigate")
def investigate_endpoint(body: InvestigateRequest) -> dict[str, Any]:
    payload = body.model_dump(exclude={"related_logs"})
    payload["event_id"] = str(payload["event_id"])
    raw_attack = payload["attack_type"].strip().lower()
    payload["attack_type"] = ATTACK_MAP.get(raw_attack, payload["attack_type"])
    return get_investigation(payload, related_logs=body.related_logs)