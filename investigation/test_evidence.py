"""Tests for factual evidence counts and their short text summaries."""

from datetime import datetime, timedelta

import pytest

from investigation.evidence import build_evidence, format_evidence_lines


IP = "10.0.0.9"
START = datetime(2026, 11, 29, 10, 0, 0)


def _log(seconds: int, url: str, status: int, payload: str, label: str) -> dict[str, object]:
    return {
        "time": (START + timedelta(seconds=seconds)).isoformat(),
        "ip": IP,
        "url": url,
        "status": status,
        "payload": payload,
        "label": label,
    }


@pytest.mark.parametrize(
    ("attack_type", "logs", "expected_match_count", "expected_span", "expected_sentence"),
    [
        (
            "sqli",
            [
                _log(0, "/search?q=UNION%20SELECT", 403, "UNION SELECT", "sqli"),
                _log(20, "/items?id=DROP%20TABLE", 500, "DROP TABLE", "sqli"),
            ],
            2,
            20,
            "2 SQLi payload requests across 20 seconds",
        ),
        (
            "xss",
            [
                _log(0, "/comments", 400, "<script>alert(1)</script>", "xss"),
                _log(10, "/profile?q=javascript:alert(1)", 403, "", "xss"),
            ],
            2,
            10,
            "2 XSS payload requests across 10 seconds",
        ),
        (
            "brute_force",
            [_log(seconds, "/login", 401, "user=admin", "brute_force") for seconds in (0, 5, 10)],
            3,
            10,
            "3 brute-force failed login requests across 10 seconds",
        ),
        (
            "traffic_spike",
            [_log(seconds, "/api/items", 200, "", "traffic_spike") for seconds in (0, 1, 2, 3)],
            4,
            3,
            "4 traffic-spike requests across 3 seconds",
        ),
    ],
)
def test_builds_counts_and_sentences_for_each_attack_type(
    attack_type: str,
    logs: list[dict[str, object]],
    expected_match_count: int,
    expected_span: int,
    expected_sentence: str,
) -> None:
    evidence = build_evidence({"ip": IP, "attack_type": attack_type}, logs)
    lines = format_evidence_lines(evidence)

    assert evidence["total_requests_from_ip"] == len(logs)
    assert evidence["requests_in_last_60s"] == len(logs)
    assert evidence["matching_attack_requests"] == expected_match_count
    assert evidence["time_span_seconds"] == expected_span
    assert any(expected_sentence in line for line in lines)
    assert evidence["limited_evidence"] is False


def test_counts_failed_logins_and_statuses_from_same_ip_only() -> None:
    logs = [
        _log(0, "/login", 401, "", "normal"),
        _log(5, "/login/reset", 403, "", "normal"),
        _log(10, "/home", 401, "", "normal"),
        {**_log(15, "/login", 401, "", "normal"), "ip": "10.0.0.10"},
    ]

    evidence = build_evidence({"ip": IP, "attack_type": "brute_force"}, logs)

    assert evidence["total_requests_from_ip"] == 3
    assert evidence["failed_login_count"] == 2
    assert evidence["distinct_urls"] == 3
    assert evidence["status_code_breakdown"] == {"401": 2, "403": 1}


def test_empty_logs_mark_evidence_limited_without_inventing_times() -> None:
    evidence = build_evidence({"ip": IP, "attack_type": "sqli"}, [])
    lines = format_evidence_lines(evidence)

    assert evidence["limited_evidence"] is True
    assert evidence["total_requests_from_ip"] == 0
    assert evidence["requests_in_last_60s"] is None
    assert evidence["first_seen"] is None
    assert evidence["last_seen"] is None
    assert evidence["time_span_seconds"] is None
    assert "0 related logs were available, so evidence is limited." in lines


def test_examples_are_unique_and_limited_to_three() -> None:
    logs = [_log(i, f"/path/{i}", 200, f"payload-{i}", "normal") for i in range(5)]
    evidence = build_evidence({"ip": IP, "attack_type": "traffic_spike"}, logs)

    assert len(evidence["example_urls"]) == 3
    assert len(evidence["example_payloads"]) == 3
