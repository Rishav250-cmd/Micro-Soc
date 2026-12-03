# MicroSOC Backend

MicroSOC accepts network logs, stores them in SQLite, and creates one-source detections from Varish's ML service. In stateful mode the service checks `ml/rules.py` first and uses the LSTM when no rule matches; the backend's rules are only the fallback when ML is unavailable.

## Run the API

From this `backend/` directory, create and activate a virtual environment, install the dependencies, then start the development server:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

The API is available at `http://127.0.0.1:8000`. The SQLite database file `microsoc.db` is created in this directory when the app starts. Interactive API documentation is at `http://127.0.0.1:8000/docs`.

## ML request mode

Set `ML_MODE=stateful` to send one current log to `/predict`; Varish's `ml/rules.py` checks the event first and the service falls back to LSTM inference when no rule matches. The per-IP LSTM history stays in memory, so restart the ML service before every dataset load in stateful mode. Set `ML_MODE=stateless` to send up to three same-IP logs from the database to `/predict_stateless` in time order; this mode runs the LSTM only.

## Response agent and approvals

The backend bridge defaults the response agent to the live backend MCP tools at `http://localhost:8000/mcp/tools`; set `USE_MOCK_MCP=true` only when you want simulated actions. High and critical rate-limit or block actions wait in the approval queue. If the agent cannot finish its recommendation for a high or critical detection, the backend proposes a block for analyst review and does not execute it automatically.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Check that the API is running. |
| `POST` | `/logs` | Save one log event or a list of events, then classify it in the background. |
| `GET` | `/logs` | List recent logs; supports `limit` and `ip` filters. |
| `GET` | `/detections` | List detections; supports `attack_type`, `severity`, `ip`, `source`, and `limit` filters. |
| `GET` | `/detections/{id}` | Get one detection by ID. |
| `POST` | `/detections/seed` | Insert five sample detections for dashboard development. |
| `GET` | `/incidents` | List incidents keyed by codes such as `inc_12`; supports `source=rule` or `source=ml`. |
| `GET` | `/incidents/stats` | Return incident counts by status, attack type, severity, and source, plus average ML score. |
| `GET` | `/incidents/{incident_id}` | Get an incident by its code. |
| `GET` | `/ml/status` | Report ML configuration and service reachability. |
| `POST` | `/approvals/{incident_id}` | Record `approved` or `rejected`, then resume the response agent. |
| `POST` | `/mcp/tools/alert` | Response agent HTTP action endpoint. |
| `POST` | `/mcp/tools/rate_limit` | Apply the configured rate limit (10 requests/minute by default). |
| `POST` | `/mcp/tools/block_ip` | Block an IP after the response agent is approved. |
| `POST` | `/mcp/tools/report` | Generate an incident report for backend use. |
| `POST` | `/mcp/sdk/` | MCP SDK Streamable HTTP endpoint exposing the same three actions. |
| `GET` | `/report` | Generate the backend-only incident report. |
| `GET` | `/blocked-ips` | List IPs blocked by approved actions. |

Each detected event creates at most one incident with code `inc_<event_id>`. The source is `rule` for a Varish ML rule match or backend fallback, and `ml` for an LSTM result. The backend never combines the two into a hybrid detection. New detections run through the response agent in a background task. Set `MCP_SERVER_URL=http://localhost:8000/mcp/tools` and
`USE_MOCK_MCP=false` in the server environment to use the live HTTP tools.

Tool requests contain `incident_id`, `ip`, `attack_type`, `severity`, and
`reason`. Tool responses include `status`, `message`, `data`, `tool`,
`simulated`, and `details`; business failures return HTTP 200 with
`status: "failed"`.

The tool routes are also listed in `/docs` and use the API's CORS middleware.

## Standalone MCP server

Run the SDK server from this directory with:

```bash
python -m app.mcp.server
```

It registers `send_alert(incident_code, message, severity)`,
`rate_limit_ip(ip, reason, incident_code, limit_per_minute=10)`,
`block_ip(ip, reason, incident_code)`, and the backend-only
`generate_report(incident_code)`. Successful and failed results share the
shape `status`, `message`, `data`, `tool`, `simulated`, and `details`.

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
curl 'http://127.0.0.1:8000/detections?attack_type=sqli&limit=10'
curl 'http://127.0.0.1:8000/detections?severity=critical&ip=192.0.2.10'
curl http://127.0.0.1:8000/detections/1
```

Seed sample detections before real logs are available:

```bash
curl -X POST http://127.0.0.1:8000/detections/seed
```
