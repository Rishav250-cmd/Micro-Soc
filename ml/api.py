import csv
import os
from contextlib import asynccontextmanager
from typing import List, Optional
from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel
from ml.detector import MicroSOCDetector

detector = None

FEEDBACK_FILE = "ml/feedback_logs.csv"
VALID_LABELS = {"normal", "sql_injection", "xss", "brute_force", "traffic_spike"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    global detector
    detector = MicroSOCDetector()
    yield


app = FastAPI(title="MicroSOC ML API", lifespan=lifespan)


class LogEntry(BaseModel):
    time: str
    ip: str
    method: str = "GET"
    url: str = ""
    status: int = 200
    payload: Optional[str] = ""
    label: Optional[str] = None

class BatchRequest(BaseModel):
    logs: List[LogEntry]


class FeedbackEntry(LogEntry):
    true_label: str


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": detector is not None}


@app.get("/metrics")
def metrics():
    return detector.get_metrics()


@app.post("/predict")
def predict(log: LogEntry, background_tasks: BackgroundTasks, use_rules: bool = True):
    def queue_shadow_score(window):
        background_tasks.add_task(detector.record_rule_shadow_score, window)

    return detector.predict(
        log.model_dump(),
        use_rules=use_rules,
        rule_shadow_callback=queue_shadow_score,
    )


@app.post("/predict_batch")
def predict_batch(req: BatchRequest, background_tasks: BackgroundTasks, use_rules: bool = True):
    def queue_shadow_score(window):
        background_tasks.add_task(detector.record_rule_shadow_score, window)

    results = [
        detector.predict(
            log.model_dump(),
            use_rules=use_rules,
            rule_shadow_callback=queue_shadow_score,
        )
        for log in req.logs
    ]
    return {"results": results}


@app.post("/predict_stateless")
def predict_stateless(req: BatchRequest):
    if not req.logs:
        raise HTTPException(status_code=400, detail="logs list cannot be empty")
    return detector.predict_stateless([log.model_dump() for log in req.logs])


@app.post("/feedback")
def submit_feedback(entry: FeedbackEntry):
    if entry.true_label not in VALID_LABELS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid label. Must be one of: {sorted(VALID_LABELS)}",
        )

    file_exists = os.path.isfile(FEEDBACK_FILE)
    with open(FEEDBACK_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["time", "ip", "method", "url", "status", "payload", "true_label"])
        writer.writerow([
            entry.time,
            entry.ip,
            entry.method,
            entry.url,
            entry.status,
            entry.payload,
            entry.true_label,
        ])

    return {"status": "saved", "file": FEEDBACK_FILE, "true_label": entry.true_label}
