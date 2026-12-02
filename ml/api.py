from contextlib import asynccontextmanager
from typing import List, Optional
from fastapi import FastAPI
from pydantic import BaseModel

from ml.detector import MicroSOCDetector

detector = None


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


class BatchRequest(BaseModel):
    logs: List[LogEntry]


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": detector is not None}


@app.post("/predict")
def predict(log: LogEntry):
    return detector.predict(log.model_dump())


@app.post("/predict_batch")
def predict_batch(req: BatchRequest):
    results = [detector.predict(log.model_dump()) for log in req.logs]
    return {"results": results}
