"""Rule-based investigation tests for one sample of each attack type."""

from datetime import datetime, timedelta

import pytest

from investigation.agent import investigate
from investigation.schemas import DetectionIn, InvestigationOut


IP = "10.0.0.9"
START = datetime(2026, 11, 29, 10, 0, 0)


def _log(
    seconds: float,
    method: str,
    url: str,
    status: int,
    payload: str,
    label: str,
) -> dict[str, object]:
    return {
        "time": (START + timedelta(seconds=seconds)).isoformat(timespec="milliseconds"),
        "ip": IP,
        "method": method,
        "url": url,
        "status": status,
        "payload": payload,
        "label": label,
    }


@pytest.mark.parametrize(
    ("attack_type", "reason", "logs", "expected_text"),
    [
        (
            "sqli",
            "UNION SELECT found in the request.",
            [
                _log(0, "GET", "/search?q=UNION%20SELECT", 403, "UNION SELECT", "sqli"),
                _log(10, "GET", "/search?q=%27%20OR%201%3D1", 403, "' OR 1=1", "sqli"),
                _log(20, "GET", "/items?id=DROP%20TABLE", 500, "DROP TABLE", "sqli"),
            ],
            "matching UNION SELECT",
        ),
        (
            "xss",
            "An event handler appeared in the payload.",
            [
                _log(0, "POST", "/comments", 400, "<script>alert(1)</script>", "xss"),
                _log(10, "POST", "/comments", 400, "<img src=x onerror=alert(1)>", "xss"),
                _log(20, "GET", "/profile?q=javascript:alert(1)", 403, "", "xss"),
            ],
            "XSS payloads",
        ),
        (
            "brute_force",
            "Repeated failed logins from one IP.",
            [
                _log(index * 5, "POST", "/login", 401, "user=admin", "normal")
                for index in range(6)
            ],
            "6 failed login requests",
        ),
        (
            "traffic_spike",
            "High request count in a short period.",
            [
                _log(index / 10, "GET", ["/", "/products", "/api/items"][index % 3], 200, "", "normal")
                for index in range(60)
            ],
            "60 requests",
        ),
    ],
)
def test_investigate_each_attack_type(
    attack_type: str,
    reason: str,
    logs: list[dict[str, object]],
    expected_text: str,
) -> None:
    detection = DetectionIn(
        event_id=f"evt_{attack_type}",
        ip=IP,
        attack_type=attack_type,
        severity="high",
        score=0.92,
        reason=reason,
    )

    report = investigate(detection, logs)

    assert isinstance(report, InvestigationOut)
    assert report.risk_level in ("high", "critical")
    assert report.confidence == 0.92
    assert report.source == "rules"
    assert expected_text in report.explanation
    assert report.evidence
    assert report.recommended_focus
