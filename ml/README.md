# MicroSOC — ML & Rules Detection Engine

Hybrid intrusion detection API combining a deterministic rule fast-path with a 2-layer LSTM (`steps=3`, 10 features) trained on `HttpParamsDataset`.

## Files
- `ml/features.py` — Extracts 10 numerical features per log (with URL decoding) and tracks per-IP `time_diff`.
- `ml/rules.py` — Fast-path signature checks (`sqli`, `xss`) and per-IP sliding-window counters (`brute_force`: 5 `401`s in 10s, `traffic_spike`: 15 requests in 5s).
- `ml/detector.py` — Updates per-IP 3-step `deque` history, optionally short-circuits on rule hits (`use_rules=True`), runs LSTM inference, computes anomaly `score` (`1 - P(normal)`), applies 10s per-IP alert cooldown, and exposes stateless inference.
- `ml/api.py` — FastAPI server loading artifacts from `ml/artifacts/` at startup on port `8002`.
- `ml/retrain.py` — Offline fine-tuning script (`lr=1e-4`, 3 epochs) that adapts `microsoc_lstm.keras` on analyst corrections from `ml/feedback_logs.csv` with automatic model backup.
- `ml/train_microsoc_lstm.ipynb` — Training notebook with IP-based split, seed, and evaluation outputs.
- `ml/test_api.py` — End-to-end API verification script.

## Setup & Run
From the repo root (`Micro-Soc/`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn ml.api:app --reload --port 8002
```

- Swagger UI: `http://127.0.0.1:8002/docs`
- Run tests (in a second terminal while server is running): `python ml/test_api.py`

## Model & Evaluation
- **Architecture:** 2-layer LSTM `(128, 64)` over 5-step per-IP windows (`10` engineered features)
- **Split & Reproducibility:** 3-way IP-based split (`70%` train / `15%` val / `15%` test, zero IP leakage), `seed=42`. Model selection uses `val` (`Val Macro F1: 0.9914`); held-out `test` is evaluated once.

| Class | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| `brute_force` | 1.0000 | 0.9583 | 0.9787 | 24 |
| `normal` | 0.9935 | 1.0000 | 0.9968 | 1,230 |
| `sqli` | 0.9897 | 1.0000 | 0.9948 | 192 |
| `traffic_spike` | 1.0000 | 0.9708 | 0.9852 | 240 |
| `xss` | 1.0000 | 0.9753 | 0.9875 | 81 |
| **Macro Avg** | **0.9966** | **0.9809** | **0.9886** | **1,767** |
| **Accuracy** | | | **0.9943** | **1,767** |


## Endpoints

### `GET /health`
```json
{"status": "ok", "model_loaded": true}
```

### `GET /metrics`
Returns live in-memory counters: `total_logs_scanned`, `detections_by_class`, `detections_by_source`, `downgraded_false_positives`, `suppressed_alerts`, `avg_latency_ms`, and `rule_lstm_shadow_scoring` (`scored_rule_hits`, `average_score`, and `last_score`).

### `POST /predict?use_rules=true`
Pass `?use_rules=false` to bypass `ml/rules.py` and run pure LSTM inference (recommended when integrating with an external backend rule engine).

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
  "attack_type": "sql_injection",
  "confidence": 0.96,
  "score": 0.96,
  "probabilities": {
    "brute_force": 0.0,
    "normal": 0.0,
    "sql_injection": 0.96,
    "traffic_spike": 0.0,
    "xss": 0.0
  },
  "severity": "high",
  "source": "rule",
  "suppressed": false,
  "reason": "matched sql_injection pattern: or 1=1",
  "lstm_checked": true,
  "lstm_score": 0.91,
  "lstm_label": "sqli"
}
```
- On a rule hit, the API adds `lstm_checked`, `lstm_score`, and `lstm_label` after shadow-scoring the same input, with a 300 ms wait limit. If scoring times out or fails, these fields are omitted. This does not change the rule's label, score, source, reason, or other fields. On the LSTM path, these fields are omitted.
- Set `SCORE_WITH_LSTM_ON_RULE_HIT=false` to skip rule-hit shadow scoring. It defaults to `true`.
- `attack_type`: `normal`, `sql_injection`, `xss`, `brute_force`, `traffic_spike`
- `score`: anomaly score (`1 - P(normal)`) in `[0.0, 1.0]`
- `probabilities`: full 5-class probability distribution
- `severity`: `none`, `medium`, `high`
- `source`: `rule` or `lstm`
- `suppressed`: `true` if the same `(ip, attack_type)` alerted within the last 10s

### `POST /predict_batch?use_rules=true`
Send `{"logs": [ ... ]}` to receive `{"results": [ ... ]}`.

### `POST /predict_stateless`
Stateless LSTM inference on the last 1–3 logs of a single IP (`{"logs": [ ... ]}`) without mutating server-side IP memory. Returns the same response schema as `/predict` with `"source": "lstm"`.

### `POST /feedback`
Appends an analyst-corrected log (all 6 `LogEntry` fields + `true_label`) to `ml/feedback_logs.csv`.

## Adaptive Retraining
Fine-tune `microsoc_lstm.keras` on collected feedback (creates a one-time backup at `ml/artifacts/microsoc_lstm_backup.keras`):
```powershell
python -m ml.retrain
```

## Notes for Integration & Reproducibility
- **`score` & `raw_attack_type` semantics:**
  - On the **LSTM path**, `score` is always the raw anomaly probability `1 - P(normal)`. If a non-normal prediction falls below `CONF_THRESHOLD` (`0.65`), `attack_type` is downgraded to `"normal"`, while `raw_attack_type` preserves the original predicted class.
  - On the **rule path**, `score` equals the deterministic rule confidence (`0.95`–`0.98`).
- **Label mapping:** The API uses `sql_injection`. Existing model artifacts and the training notebook may store the internal class as `sqli`; the detector maps that class at the API boundary. Feedback accepts `sql_injection` and translates it for the existing model during retraining.
- **Training environment & dataset:** Trained in Google Colab on `HttpParamsDataset` (CSIC/HTTP params dataset, external to repo) using `tensorflow`, `scikit-learn`, `pandas`, `numpy`, `matplotlib`, and `seaborn`.
