# MicroSOC

MicroSOC accepts network logs, detects SQL injection, XSS, brute-force and traffic-spike activity, and records each detected event as an incident. High-impact response actions wait for an analyst decision.

## Run the backend

From `backend/`, install dependencies and start the API:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export USE_MOCK_MCP=false
export MCP_SERVER_URL=http://localhost:8000/mcp/tools
export GOOGLE_API_KEY=your-google-api-key
export AUTO_RUN_AGENT=true
export AGENT_MAX_RUNS=20
uvicorn app.main:app --reload --port 8000
```

The API docs are at [http://localhost:8000/docs](http://localhost:8000/docs). CORS is enabled for the dashboard. `GET /logs` includes `blocked` and `rate_limited` flags.

## Day 2 endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/logs` | Save one or many logs, run detections, and create incidents. |
| `GET` | `/logs?ip=...` | Read saved logs, including blocked and rate-limited flags. |
| `GET` | `/incidents` | List incidents; supports `status`, `attack_type`, `ip`, and `limit`. |
| `GET` | `/incidents/stats` | Counts by status, attack type, and severity. |
| `GET` | `/incidents/{id_or_code}` | Read an incident and its ActionLog history. |
| `PATCH` | `/incidents/{id_or_code}` | Update `action`, `status`, or `verified`. |
| `POST` | `/incidents/seed` | Create five dashboard examples. |
| `GET` | `/approvals/pending` | List incidents waiting for an analyst. |
| `POST` | `/approvals/{incident_code}` | Approve or reject and resume the response agent. |
| `POST` | `/agent/run/{incident_code}` | Run the response agent manually for an open incident. |
| `POST` | `/mcp/tools/alert` | Send an alert through the response tool. |
| `POST` | `/mcp/tools/rate_limit` | Apply the configured 10 requests/minute limit. |
| `POST` | `/mcp/tools/block_ip` | Store or reactivate a blocked IP. |
| `POST` | `/mcp/tools/report` | Generate a backend-only incident report. |
| `GET` | `/blocked-ips` | List stored IP blocks. |

Each event has at most one incident, with code `inc_<event_id>`. If multiple detection rules match, the incident uses the highest score and its severity. Active blocked IPs still have their logs stored, but those requests are flagged `blocked` and do not create new incidents. Active rate limits set the `rate_limited` log flag.

## Interface for teammates

The `alert`, `rate_limit`, and `block_ip` HTTP tools accept this JSON body:

```json
{
  "incident_id": "inc_12",
  "ip": "203.0.113.10",
  "attack_type": "sql_injection",
  "severity": "critical",
  "reason": "The SQLi rule matched a UNION SELECT payload."
}
```

They return HTTP 200 for business results, including failures. The body shape is:

```json
{
  "status": "success",
  "message": "IP 203.0.113.10 is blocked.",
  "data": {"ip": "203.0.113.10", "incident_id": "inc_12"},
  "tool": "block_ip",
  "simulated": false,
  "details": "IP block stored in the database."
}
```

Malformed request bodies return HTTP 422. Tool calls write an ActionLog row and update the incident action and status. `needs_approval` in the response agent recommendation is a JSON boolean (`true` or `false`).

Approval requests use:

```json
{"decision": "approved", "reviewer": "soc_analyst"}
```

`decision` must be `approved` or `rejected`; `reviewer` defaults to `soc_analyst`. Approved blocks create a `BlockedIP` row. Rejected incidents close without blocking the IP.

The backend-only report route takes `{"incident_id":"inc_12"}`. It is not called by Vaibhav's agent.

`AUTO_RUN_AGENT` defaults to `true`. `AGENT_MAX_RUNS` defaults to `20` and caps auto-runs in a single bulk request. Remaining incidents stay open and can be started with `POST /agent/run/{incident_code}`. The backend loads the project `.env` at startup and logs a warning when `GOOGLE_API_KEY` is missing.

## Standalone MCP server

From `backend/`, run:

```bash
python -m app.mcp.server
```

The SDK server registers `send_alert(incident_code, message, severity)`, `rate_limit_ip(ip, reason, incident_code, limit_per_minute=10)`, `block_ip(ip, reason, incident_code)`, and backend-only `generate_report(incident_code)`. The handlers open their own database sessions and call the same plain functions used by the HTTP routes.

## Examples

Submit an SQL injection log:

```bash
curl -X POST http://localhost:8000/logs \
  -H 'Content-Type: application/json' \
  -d '{"time":"2026-12-02T10:00:00","ip":"203.0.113.10","method":"GET","url":"/search","status":200,"payload":"UNION SELECT username FROM users"}'
```

Review and approve an incident:

```bash
curl http://localhost:8000/approvals/pending
curl -X POST http://localhost:8000/approvals/inc_12 \
  -H 'Content-Type: application/json' \
  -d '{"decision":"approved","reviewer":"soc_analyst"}'
```

Call the block tool directly:

```bash
curl -X POST http://localhost:8000/mcp/tools/block_ip \
  -H 'Content-Type: application/json' \
  -d '{"incident_id":"inc_12","ip":"203.0.113.10","attack_type":"sql_injection","severity":"critical","reason":"Analyst-approved SQLi containment."}'
```

## Day 2 flow check

With the API running using the environment above, run this from the repository root:

```bash
USE_MOCK_MCP=false python scripts/day2_flow_test.py
```

The default run submits all of `logs.json`; the response agent runs for every detected incident and this can make hundreds of model requests. Add `--sample` to submit only three representative SQLi events for a quicker flow check. The script prints the final incident, its ActionLog rows, and `/incidents/stats` after checking the blocked follow-up log.
