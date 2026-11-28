# MicroSOC Backend

MicroSOC accepts network logs, stores them in SQLite, and creates detections when its rules find attack patterns.

## Run the API

From this `backend/` directory, create and activate a virtual environment, install the dependencies, then start the development server:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

The API is available at `http://127.0.0.1:8000`. The SQLite database file `microsoc.db` is created in this directory when the app starts. Interactive API documentation is at `http://127.0.0.1:8000/docs`.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Check that the API is running. |
| `POST` | `/logs` | Save one log event or a list of events, then run detection rules. |
| `GET` | `/logs` | List recent logs; supports `limit` and `ip` filters. |
| `GET` | `/detections` | List detections; supports `attack_type`, `severity`, `ip`, and `limit` filters. |
| `GET` | `/detections/{id}` | Get one detection by ID. |
| `POST` | `/detections/seed` | Insert five sample detections for dashboard development. |

## Examples

Check the service:

```bash
curl http://127.0.0.1:8000/health
```

Submit a log event that matches the SQL injection rule:

```bash
curl -X POST http://127.0.0.1:8000/logs \
  -H 'Content-Type: application/json' \
  -d '{
    "time": "2026-11-28T10:00:00",
    "ip": "192.0.2.10",
    "method": "GET",
    "url": "/search?q=%27%20OR%201%3D1",
    "status": 200,
    "payload": ""
  }'
```

The response contains the saved log ID. View detections and filter them:

```bash
curl 'http://127.0.0.1:8000/detections?attack_type=sql_injection&limit=10'
curl 'http://127.0.0.1:8000/detections?severity=critical&ip=192.0.2.10'
curl http://127.0.0.1:8000/detections/1
```

Seed sample detections before real logs are available:

```bash
curl -X POST http://127.0.0.1:8000/detections/seed
```
