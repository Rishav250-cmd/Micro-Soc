import json
from response_agent.agent import process_detection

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


def run_tests():
    for det in FAKE_DETECTIONS:
        result = process_detection(det)
        print(f"\n--- {det['event_id']} ({det['attack_type']}) ---")
        print(json.dumps(result, indent=2))

        assert result["incident_id"] == f"inc_{det['event_id']}"
        assert result["action"] in {"alert", "rate_limit", "block_ip"}
        assert isinstance(result["needs_approval"], bool)
        if result["action"] == "block_ip":
            assert result["needs_approval"] is True


if __name__ == "__main__":
    run_tests()