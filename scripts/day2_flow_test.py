"""Exercise the real Day 2 flow against a running local MicroSOC API.

By default the script submits all source records in ``logs.json``. The
response agent runs for every detected event, so this can take much longer
and use more model requests. Pass ``--sample`` to send only three representative
SQLi events for a shorter flow check.

Start the API from ``backend/`` with ``USE_MOCK_MCP=false`` and
``MCP_SERVER_URL=http://localhost:8000/mcp/tools`` before running this script.
"""

import argparse
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import unquote

import requests


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOGS_FILE = ROOT / "logs.json"
WAIT_SECONDS = 300


def _decoded_text(event: dict) -> str:
    return unquote(f"{event.get('url', '')} {event.get('payload', '')}").lower()


def _scenario_rows(source_rows: list[dict]) -> tuple[list[dict], dict[str, int]]:
    """Choose critical, rejectable, and invalid-IP-test SQLi rows from the file."""
    critical_matches = []
    sleep_matches = []
    for index, event in enumerate(source_rows):
        if event.get("label") != "sqli":
            continue
        text = _decoded_text(event)
        if "union select" in text or "drop table" in text:
            critical_matches.append((index, event["ip"]))
        if "sleep(" in text:
            sleep_matches.append((index, event["ip"]))

    if not critical_matches:
        raise RuntimeError("logs.json must contain critical SQLi examples")
    critical_index, critical_ip = critical_matches[0]
    rejection_match = next(
        (item for item in critical_matches[1:] if item[1] != critical_ip),
        None,
    )
    if rejection_match is None:
        raise RuntimeError("logs.json must contain a second critical SQLi example from another IP")
    rejection_index, rejection_ip = rejection_match
    invalid_match = next(
        (item for item in sleep_matches if item[1] not in {critical_ip, rejection_ip}),
        None,
    )
    if invalid_match is None:
        raise RuntimeError("logs.json must contain a sleep() SQLi example from a third IP")
    invalid_index, _ = invalid_match
    role_indexes = {
        "approve": critical_index,
        "reject": rejection_index,
        "invalid": invalid_index,
    }
    events = [source_rows[index] for index in role_indexes.values()]
    if len({event["ip"] for event in events}) != 3:
        raise RuntimeError("The three SQLi flow examples must have different source IPs")
    return events, role_indexes


def _fresh_test_ips(events: list[dict]) -> list[dict]:
    """Remap source IPs into a test-only range so reruns avoid old blocks."""
    source_ips = list(dict.fromkeys(event["ip"] for event in events))
    start = secrets.randbelow(131_000)
    ip_map = {
        source_ip: str(IPv4Address("198.18.0.1") + ((start + index) % 131_000))
        for index, source_ip in enumerate(source_ips)
    }
    return [{**event, "ip": ip_map[event["ip"]]} for event in events]


def _get_json(session: requests.Session, url: str, **kwargs):
    response = session.get(url, timeout=30, **kwargs)
    response.raise_for_status()
    return response.json()


def _wait_for_pending(session: requests.Session, base_url: str, code: str) -> dict:
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        pending = _get_json(session, f"{base_url}/approvals/pending")
        match = next((item for item in pending if item["code"] == code), None)
        if match:
            return match
        incident_response = session.get(f"{base_url}/incidents/{code}", timeout=30)
        if incident_response.status_code == 200:
            incident = incident_response.json()
            if incident["status"] == "failed":
                raise RuntimeError(f"Agent failed before approval: {incident}")
        time.sleep(1)
    raise TimeoutError(f"Incident {code} did not become pending within {WAIT_SECONDS}s")


def _check_action_log(incident: dict, tool: str, result_status: str) -> dict:
    matches = [
        row for row in incident.get("action_logs", [])
        if row["tool"] == tool and row["result_status"] == result_status
    ]
    if not matches:
        raise AssertionError(f"No {result_status} ActionLog for {tool}: {incident}")
    if len(matches) != 1:
        raise AssertionError(f"Expected one ActionLog for {tool}, found {len(matches)}")
    return matches[-1]


def run_flow(base_url: str, logs_file: Path, full_dataset: bool) -> dict:
    if os.getenv("USE_MOCK_MCP", "").lower() != "false":
        raise RuntimeError("Set USE_MOCK_MCP=false for both the API and this script")

    source_rows = json.loads(logs_file.read_text(encoding="utf-8"))
    if not isinstance(source_rows, list) or not source_rows:
        raise RuntimeError(f"{logs_file} must contain a non-empty JSON list")

    if full_dataset:
        source_events = source_rows
        _, role_indexes = _scenario_rows(source_rows)
    else:
        source_events, _ = _scenario_rows(source_rows)
        role_indexes = {"approve": 0, "reject": 1, "invalid": 2}
    submitted_events = _fresh_test_ips(source_events)
    submitted_events[role_indexes["invalid"]]["ip"] = "not-an-ip"

    with requests.Session() as session:
        response = session.post(
            f"{base_url}/logs",
            json=submitted_events,
            timeout=600,
        )
        response.raise_for_status()
        event_ids = response.json()["ids"]
        if len(event_ids) != len(submitted_events):
            raise AssertionError("POST /logs returned a different number of event IDs")

        role_codes = {
            role: f"inc_{event_ids[index]}"
            for role, index in role_indexes.items()
        }
        incident_list = _get_json(
            session,
            f"{base_url}/incidents",
            params={"limit": len(event_ids) + 100},
        )
        event_id_set = set(event_ids)
        submitted_incidents = [
            incident for incident in incident_list if incident["event_id"] in event_id_set
        ]
        event_counts: dict[int, int] = {}
        for incident in submitted_incidents:
            event_counts[incident["event_id"]] = event_counts.get(incident["event_id"], 0) + 1
        if any(count != 1 for count in event_counts.values()):
            raise AssertionError(f"More than one incident was created for an event: {event_counts}")
        if not all(code in {item["code"] for item in submitted_incidents} for code in role_codes.values()):
            raise AssertionError("A selected SQLi event did not create an incident")

        approved_code = role_codes["approve"]
        approved_pending = _wait_for_pending(session, base_url, approved_code)
        if approved_pending["action"] != "block_ip":
            raise AssertionError(f"Expected block_ip for critical SQLi, got {approved_pending}")
        approved_ip = approved_pending["ip"]

        approval = session.post(
            f"{base_url}/approvals/{approved_code}",
            json={"decision": "approved", "reviewer": "day2_flow_test"},
            timeout=180,
        )
        approval.raise_for_status()
        approval_result = approval.json()
        if approval_result["approval_status"] != "approved":
            raise AssertionError(approval_result)

        blocked_rows = _get_json(session, f"{base_url}/blocked-ips")
        if not any(row["ip"] == approved_ip for row in blocked_rows):
            raise AssertionError(f"Approved IP {approved_ip} was not stored in BlockedIP")

        marker = f"day2-blocked-check-{secrets.token_hex(5)}"
        followup = {
            "time": datetime.now(timezone.utc).isoformat(),
            "ip": approved_ip,
            "method": "GET",
            "url": f"/health-check/{marker}",
            "status": 200,
            "payload": "",
            "label": "day2_flow_test",
        }
        followup_response = session.post(f"{base_url}/logs", json=followup, timeout=30)
        followup_response.raise_for_status()
        saved_followups = _get_json(
            session,
            f"{base_url}/logs",
            params={"ip": approved_ip, "limit": 20},
        )
        blocked_log = next((row for row in saved_followups if marker in row["url"]), None)
        if blocked_log is None or blocked_log["blocked"] is not True:
            raise AssertionError(f"Follow-up request was not marked blocked: {blocked_log}")
        if any(item["event_id"] == blocked_log["id"] for item in _get_json(session, f"{base_url}/incidents", params={"limit": 10000})):
            raise AssertionError("Blocked follow-up request unexpectedly created an incident")

        rejected_code = role_codes["reject"]
        rejected_pending = _wait_for_pending(session, base_url, rejected_code)
        if rejected_pending["ip"] == approved_ip:
            raise AssertionError("The rejection scenario must use a different IP")
        rejection = session.post(
            f"{base_url}/approvals/{rejected_code}",
            json={"decision": "rejected", "reviewer": "day2_flow_test"},
            timeout=180,
        )
        rejection.raise_for_status()
        rejected_incident = _get_json(session, f"{base_url}/incidents/{rejected_code}")
        if rejected_incident["status"] != "closed":
            raise AssertionError(f"Rejected incident should be closed: {rejected_incident}")
        blocked_rows = _get_json(session, f"{base_url}/blocked-ips")
        if any(row["ip"] == rejected_pending["ip"] for row in blocked_rows):
            raise AssertionError("Rejected incident unexpectedly created a BlockedIP row")

        invalid_code = role_codes["invalid"]
        _wait_for_pending(session, base_url, invalid_code)
        invalid_approval = session.post(
            f"{base_url}/approvals/{invalid_code}",
            json={"decision": "approved", "reviewer": "day2_flow_test"},
            timeout=30,
        )
        invalid_approval.raise_for_status()
        invalid_result = invalid_approval.json()["result"].get("action_result") or {}
        if invalid_result.get("status") != "failed":
            raise AssertionError(f"Invalid-IP tool call should fail cleanly: {invalid_result}")
        health = _get_json(session, f"{base_url}/health")
        if health.get("status") != "ok":
            raise AssertionError(f"API did not remain healthy after tool failure: {health}")

        final_incident = _get_json(session, f"{base_url}/incidents/{approved_code}")
        success_action_log = _check_action_log(final_incident, "block_ip", "success")
        invalid_incident = _get_json(session, f"{base_url}/incidents/{invalid_code}")
        failed_action_log = _check_action_log(invalid_incident, "block_ip", "failed")
        stats = _get_json(session, f"{base_url}/incidents/stats")

        return {
            "loaded_event_count": len(submitted_events),
            "one_incident_per_event": True,
            "approved_incident": final_incident,
            "approved_action_log": success_action_log,
            "rejected_incident": rejected_incident,
            "invalid_ip_result": invalid_result,
            "invalid_ip_action_log": failed_action_log,
            "blocked_followup_log": blocked_log,
            "blocked_ip_stored": True,
            "incident_stats": stats,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.getenv("MICROSOC_BASE_URL", "http://localhost:8000"),
    )
    parser.add_argument("--logs-file", type=Path, default=DEFAULT_LOGS_FILE)
    parser.add_argument(
        "--sample",
        action="store_true",
        help="submit only three representative SQLi rows instead of the full dataset",
    )
    args = parser.parse_args()
    try:
        summary = run_flow(args.base_url.rstrip("/"), args.logs_file, not args.sample)
    except Exception as exc:
        print(f"Day 2 flow failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
