# MicroSOC — ML & Rules Detection Engine

Hybrid intrusion detection API combining a deterministic rule fast-path with a 2-layer LSTM (`steps=3`, 10 features) trained on `HttpParamsDataset`.

## Files
- `ml/features.py` — Extracts 10 numerical features per log (with URL decoding) and tracks per-IP `time_diff`.
- `ml/rules.py` — Fast-path signature checks (`sqli`, `xss`) and per-IP sliding-window counters (`brute_force`: 5 `401`s in 10s, `traffic_spike`: 15 requests in 5s).
- `ml/detector.py` — Updates per-IP 3-step `deque` history, short-circuits on rule hits, and runs LSTM inference otherwise.
- `ml/api.py` — FastAPI server loading artifacts from `ml/artifacts/` at startup.

## Setup & Run
From the repo root (`Micro-Soc/`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn ml.api:app --reload --port 8000
```

- Swagger UI: `http://127.0.0.1:8000/docs`
- Run tests (in a second terminal while server is running): `python test_api.py`

## Endpoints

### `GET /health`
```json
{"status": "ok", "model_loaded": true}
```

### `POST /predict`
**Request:**
```json
{
  "time": "2026-12-02T12:00:02Z",
  "ip": "10.0.0.2",
  "method": "POST",
  "url": "/api/login",
  "status": 401,
  "payload": "admin' OR 1=1--"
}
```

**Response:**
```json
{
  "attack_type": "sqli",
  "confidence": 0.98,
  "severity": "high",
  "source": "rule",
  "reason": "matched sqli pattern: or 1=1"
}
```
- `attack_type`: `normal`, `sqli`, `xss`, `brute_force`, `traffic_spike`
- `severity`: `none`, `medium`, `high`
- `source`: `rule` or `lstm`

### `POST /predict_batch`
Send `{"logs": [ ... ]}` to receive `{"results": [ ... ]}`.
