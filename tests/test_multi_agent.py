import json
from response_agent.agent import process_detection, submit_approval


def test_multi_agent_pipeline():
    # 1. Non-HITL case: generates risk_assessment + final incident_report immediately
    res_low = process_detection({
        "event_id": "ma_001",
        "ip": "203.0.113.10",
        "attack_type": "Traffic Spike",
        "severity": "medium",
        "score": 0.72,
        "reason": "Sudden burst of 120 requests in 10 seconds.",
    })
    assert res_low["risk_assessment"] is not None
    assert res_low["incident_report"] is not None
    print("LOW/MEDIUM MULTI-AGENT RESULT:")
    print(json.dumps(res_low, indent=2))

    # 2. HITL case: generates risk_assessment before pausing; generates incident_report after approval
    res_crit = process_detection({
        "event_id": "ma_002",
        "ip": "198.51.100.44",
        "attack_type": "SQL Injection",
        "severity": "critical",
        "score": 0.97,
        "reason": "UNION SELECT payload detected on /login",
    })
    assert res_crit["risk_assessment"] is not None
    assert res_crit["paused_for_approval"] is True
    assert res_crit["incident_report"] is None

    resumed = submit_approval(res_crit["incident_id"], "approved")
    assert resumed["incident_report"] is not None
    print("\nCRITICAL HITL + REPORTING RESULT:")
    print(json.dumps(resumed, indent=2))


if __name__ == "__main__":
    test_multi_agent_pipeline()