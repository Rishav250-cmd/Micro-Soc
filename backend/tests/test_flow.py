"""Live end-to-end flow; run against uvicorn with USE_MOCK_MCP=false.

Example server environment (from the repository root)::

    USE_MOCK_MCP=false MCP_SERVER_URL=http://localhost:8000/mcp/tools \
      uvicorn app.main:app --app-dir backend --port 8000

The response agent also needs its configured model credentials. This script
submits a critical detection, waits for its approval interrupt, approves it,
and checks that the live REST tool call created a BlockedIP row.
"""

import time
import secrets
import os

import requests
import pytest


BASE = "http://localhost:8000"
IP = f"203.0.113.{secrets.randbelow(254) + 1}"


def test_approved_block_ip_flow() -> None:
    if os.getenv("RUN_LIVE_FLOW_TESTS", "").strip().lower() not in {"1", "true", "yes"}:
        pytest.skip("Set RUN_LIVE_FLOW_TESTS=true to run the live backend/agent flow")

    response = requests.post(
        f"{BASE}/logs",
        json={
            "time": "2026-12-02T10:00:00",
            "ip": IP,
            "method": "GET",
            "url": "/search?q=DROP%20TABLE%20users",
            "status": 200,
            "payload": "",
        },
        timeout=10,
    )
    response.raise_for_status()
    event_id = response.json()["ids"][0]
    incident_id = f"inc_{event_id}"

    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        incident_response = requests.get(f"{BASE}/incidents/{incident_id}", timeout=10)
        if incident_response.status_code == 200:
            incident = incident_response.json()
            if incident["status"] == "pending_approval":
                break
            if incident["status"] == "failed":
                raise AssertionError(incident)
        time.sleep(1)
    else:
        raise AssertionError(f"{incident_id} did not reach pending approval")

    assert incident["action"] == "block_ip", incident
    approval_response = requests.post(
        f"{BASE}/approvals/{incident_id}",
        json={"decision": "approved", "reviewer": "flow_test"},
        timeout=30,
    )
    approval_response.raise_for_status()
    assert approval_response.json()["status"] == "success", approval_response.json()

    blocked = requests.get(f"{BASE}/blocked-ips", timeout=10)
    blocked.raise_for_status()
    assert any(item["ip"] == IP and item["incident_id"] == incident_id for item in blocked.json())
