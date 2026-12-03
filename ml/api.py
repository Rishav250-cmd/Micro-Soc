import csv
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import asynccontextmanager
from threading import BoundedSemaphore
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from ml.detector import MicroSOCDetector

detector = None
logger = logging.getLogger(__name__)
SCORE_WITH_LSTM_ON_RULE_HIT = os.getenv("SCORE_WITH_LSTM_ON_RULE_HIT", "true").strip().lower() not in {
    "0", "false", "no", "off",
}
RULE_HIT_LSTM_TIMEOUT_SECONDS = 0.3
_shadow_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rule-hit-lstm")
_shadow_slot = BoundedSemaphore(1)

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


def _score_rule_hit_with_lstm(window, timeout_seconds=RULE_HIT_LSTM_TIMEOUT_SECONDS):
    """Run transparency-only inference with a hard wait limit and no queue buildup."""
    active_detector = detector
    if not SCORE_WITH_LSTM_ON_RULE_HIT or active_detector is None or timeout_seconds <= 0:
        return None
    if not _shadow_slot.acquire(blocking=False):
        logger.warning("Skipping rule-hit LSTM shadow scoring: prior scoring is still running")
        return None

    def score_and_release():
        try:
            return active_detector.score_rule_shadow_window(window)
        finally:
            _shadow_slot.release()

    submitted = False
    try:
        future = _shadow_executor.submit(score_and_release)
        submitted = True
        return future.result(timeout=min(timeout_seconds, RULE_HIT_LSTM_TIMEOUT_SECONDS))
    except FutureTimeoutError:
        logger.warning(
            "Rule-hit LSTM shadow scoring exceeded %.0f ms; returning the rule result",
            RULE_HIT_LSTM_TIMEOUT_SECONDS * 1000,
        )
    except Exception as exc:
        # A failed optional inference must never affect the primary rule result.
        if not submitted:
            _shadow_slot.release()
        logger.warning("Rule-hit LSTM shadow scoring failed: %s", exc)
    return None


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": detector is not None}


@app.get("/metrics")
def metrics():
    return detector.get_metrics()


@app.post("/predict")
def predict(log: LogEntry, use_rules: bool = True):
    return detector.predict(
        log.model_dump(),
        use_rules=use_rules,
        rule_shadow_callback=_score_rule_hit_with_lstm,
    )


@app.post("/predict_batch")
def predict_batch(req: BatchRequest, use_rules: bool = True):
    # Keep all optional LSTM work for one batch within a single 300 ms budget.
    deadline = time.perf_counter() + RULE_HIT_LSTM_TIMEOUT_SECONDS
    timeout_logged = False

    def score_with_remaining_time(window):
        nonlocal timeout_logged
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            if not timeout_logged:
                logger.warning("Batch rule-hit LSTM shadow scoring reached its 300 ms budget")
                timeout_logged = True
            return None
        return _score_rule_hit_with_lstm(window, timeout_seconds=remaining)

    results = [
        detector.predict(
            log.model_dump(),
            use_rules=use_rules,
            rule_shadow_callback=score_with_remaining_time,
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
