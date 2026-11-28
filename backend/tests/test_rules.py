"""Tests for the SQL injection and XSS detection rules."""

import pytest

from app.detection.rules import detect_sqli, detect_xss


@pytest.mark.parametrize(
    "payload",
    [
        "' OR 1=1",
        "UNION SELECT username, password FROM users",
        "sleep(5)",
    ],
)
def test_detects_sql_injection(payload: str) -> None:
    result = detect_sqli({"url": "/search", "payload": payload})

    assert result is not None
    assert result["attack_type"] == "sql_injection"
    assert result["severity"] in {"low", "medium", "high", "critical"}
    assert 0 <= result["score"] <= 1
    assert "pattern" in result["reason"]


@pytest.mark.parametrize(
    "payload",
    [
        "search=blue+shoes",
        "user=alice@example.com",
        "SELECT is a word in this harmless comment",
    ],
)
def test_ignores_normal_sql_text(payload: str) -> None:
    assert detect_sqli({"url": "/search", "payload": payload}) is None


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
    ],
)
def test_detects_xss(payload: str) -> None:
    result = detect_xss({"url": "/profile", "payload": payload})

    assert result is not None
    assert result["attack_type"] == "xss"
    assert result["severity"] in {"low", "medium", "high", "critical"}
    assert 0 <= result["score"] <= 1
    assert "pattern" in result["reason"]


@pytest.mark.parametrize(
    "payload",
    [
        "hello world",
        "image=photo.png",
        "I will alert the team tomorrow",
    ],
)
def test_ignores_normal_xss_text(payload: str) -> None:
    assert detect_xss({"url": "/profile", "payload": payload}) is None


def test_decodes_url_encoded_attack_text() -> None:
    result = detect_sqli({"url": "/search?q=%27%20OR%201%3D1", "payload": ""})

    assert result is not None
    assert "' OR 1=1" in result["reason"]
