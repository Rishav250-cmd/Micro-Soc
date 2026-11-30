"""Focused tests for the investigation agent's shared data contract."""

import pytest

from investigation.agent import investigate
from investigation.schemas import Detection, LogEvent


def test_investigation_uses_shared_detection_fields() -> None:
    detection: Detection = {
        "event_id": "evt_001",
        "ip": "203.0.113.20",
        "attack_type": "sqli",
        "severity": "high",
        "score": 0.9,
        "reason": "UNION SELECT found in request.",
    }
    logs: list[LogEvent] = [
        {
            "time": "2026-11-29T10:00:00",
            "ip": "203.0.113.20",
            "method": "GET",
            "url": "/search?q=UNION%20SELECT",
            "status": 403,
            "payload": "UNION SELECT",
            "label": "sqli",
        },
        {
            "time": "2026-11-29T10:00:01",
            "ip": "192.0.2.10",
            "method": "GET",
            "url": "/",
            "status": 200,
            "payload": "",
            "label": "normal",
        },
    ]

    report = investigate(detection, logs)

    assert report["event_id"] == "evt_001"
    assert report["attack_type"] == "sqli"
    assert report["score"] == 0.9
    assert any("Related log events from this IP: 1" in item for item in report["evidence"])
    assert report["next_steps"]


def test_investigation_rejects_out_of_range_score() -> None:
    detection: Detection = {
        "event_id": "evt_002",
        "ip": "203.0.113.20",
        "attack_type": "xss",
        "severity": "medium",
        "score": 1.2,
        "reason": "Invalid score",
    }

    with pytest.raises(ValueError, match="score"):
        investigate(detection, [])
