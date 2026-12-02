import json
from response_agent.agent import process_detection, submit_approval
from unittest.mock import patch

FAKE_DETECTIONS = [
    {
        "event_id": "evt_001",
        "ip": "192.168.1.50",
        "attack_type": "SQL Injection",
        "severity": "critical",
        "score": 0.96,
        "reason": "UNION SELECT payload detected in /login query parameter",
    },
    {
        "event_id": "evt_002",
        "ip": "10.0.0.14",
        "attack_type": "Brute Force",
        "severity": "medium",
        "score": 0.82,
        "reason": "45 failed login attempts within 60 seconds",
    },
    {
        "event_id": "evt_003",
        "ip": "172.16.0.9",
        "attack_type": "XSS",
        "severity": "high",
        "score": 0.91,
        "reason": "<script>alert(1)</script> found in /search payload",
    },
    {
        "event_id": "evt_004",
        "ip": "203.0.113.25",
        "attack_type": "Traffic Spike",
        "severity": "medium",
        "score": 0.74,
        "reason": "Request rate 5x above baseline on /api/products",
    },
    {
        "event_id": "evt_005",
        "ip": "198.51.100.8",
        "attack_type": "Abnormal Traffic",
        "severity": "low",
        "score": 0.35,
        "reason": "Unusual User-Agent header on static asset request",
    },
]


def test_day1_recommendations():
    print("\n================ DAY 1 TESTS ================")
    for det in FAKE_DETECTIONS:
        result = process_detection(det)
        rec = result["recommendation"]

        print(f"\n--- {det['event_id']} ({det['attack_type']}) ---")
        print(json.dumps(rec, indent=2))

        assert rec["incident_id"] == f"inc_{det['event_id']}"
        assert rec["action"] in {"alert", "rate_limit", "block_ip"}
        assert isinstance(rec["needs_approval"], bool)
        if rec["action"] == "block_ip":
            assert rec["needs_approval"] is True


def test_day2_flows():
    print("\n================ DAY 2 TESTS ================")

    # 1. Low-severity -> should auto-execute without pausing
    low_det = {
        "event_id": "evt_201",
        "ip": "198.51.100.8",
        "attack_type": "Abnormal Traffic",
        "severity": "low",
        "score": 0.35,
        "reason": "Unusual User-Agent header",
    }
    res1 = process_detection(low_det)
    print("\n--- FLOW 1: Auto-Execute (Low Severity) ---")
    print(json.dumps(res1, indent=2))
    assert res1["paused_for_approval"] is False
    assert res1["action_result"]["status"] == "success"

    # 2. Critical SQLi -> should pause, then execute after approval
    sqli_det = {
        "event_id": "evt_202",
        "ip": "192.168.1.50",
        "attack_type": "SQL Injection",
        "severity": "critical",
        "score": 0.96,
        "reason": "UNION SELECT payload in /login",
    }
    res2_paused = process_detection(sqli_det)
    print("\n--- FLOW 2A: Paused for Approval (SQLi) ---")
    print(json.dumps(res2_paused, indent=2))
    assert res2_paused["paused_for_approval"] is True
    assert res2_paused["action_result"] is None

    res2_approved = submit_approval(res2_paused["incident_id"], "approved")
    print("\n--- FLOW 2B: Resumed after Approval ---")
    print(json.dumps(res2_approved, indent=2))
    assert res2_approved["approval_status"] == "approved"
    assert res2_approved["action_result"]["status"] == "success"

    # 3. High XSS -> pause, then reject
    xss_det = {
        "event_id": "evt_203",
        "ip": "172.16.0.9",
        "attack_type": "XSS",
        "severity": "high",
        "score": 0.92,
        "reason": "<script>alert(1)</script> in /search",
    }
    res3_paused = process_detection(xss_det)
    res3_rejected = submit_approval(res3_paused["incident_id"], "rejected")
    print("\n--- FLOW 3: Resumed after Rejection ---")
    print(json.dumps(res3_rejected, indent=2))
    assert res3_rejected["approval_status"] == "rejected"
    assert res3_rejected["action_result"]["status"] == "skipped"

from unittest.mock import patch


def test_day3_retry_and_fallback():
    print("\n================ DAY 3 TESTS ================")

    # Test A: Transient failure -> succeeds on retry #2
    det_retry = {
        "event_id": "evt_301",
        "ip": "203.0.113.44",
        "attack_type": "Brute Force",
        "severity": "medium",
        "score": 0.85,
        "reason": "50 failed SSH attempts in 30s",
    }

    call_counter = {"count": 0}

    def flaky_mcp(action, payload):
        call_counter["count"] += 1
        if call_counter["count"] < 3:
            raise ConnectionError("Simulated MCP timeout")
        return {"status": "success", "tool": action, "details": "Succeeded after retry"}

    with patch("response_agent.actions.call_mcp_tool", side_effect=flaky_mcp):
        res_retry = process_detection(det_retry)

    print("\n--- FLOW 4: Retry Success ---")
    print(json.dumps(res_retry, indent=2))
    assert res_retry["action_result"]["status"] == "success"
    assert res_retry["retry_count"] == 2
    assert res_retry["fallback_used"] is None

    # Test B: Permanent failure on block_ip -> falls back to rate_limit
    det_fallback = {
        "event_id": "evt_302",
        "ip": "192.168.1.99",
        "attack_type": "SQL Injection",
        "severity": "critical",
        "score": 0.98,
        "reason": "OR 1=1 payload on /admin",
    }

    res_paused = process_detection(det_fallback)

    def block_always_fails(action, payload):
        if action == "block_ip":
            raise RuntimeError("Firewall API unreachable")
        return {"status": "success", "tool": action, "details": f"Fallback '{action}' executed"}

    with patch("response_agent.actions.call_mcp_tool", side_effect=block_always_fails):
        res_fallback = submit_approval(res_paused["incident_id"], "approved")

    print("\n--- FLOW 5: Fallback Action ---")
    print(json.dumps(res_fallback, indent=2))
    assert res_fallback["action_result"]["status"] == "success"
    assert res_fallback["action_result"]["tool"] == "rate_limit"
    assert res_fallback["fallback_used"] == "rate_limit"

if __name__ == "__main__":
    test_day1_recommendations()
    test_day2_flows()
    test_day3_retry_and_fallback()
    print("\nAll Day 1, Day 2, and Day 3 tests passed!")