"""Tests for Gemini response validation and rule-based fallback."""

import json

from investigation import agent
from investigation.evidence import build_evidence, format_evidence_lines


DETECTION = {
    "event_id": "evt_llm_1",
    "ip": "10.0.0.9",
    "attack_type": "sqli",
    "severity": "high",
    "score": 0.94,
    "reason": "A SQL injection pattern was detected.",
}
LOGS = [
    {
        "time": "2026-11-29T10:00:00",
        "ip": "10.0.0.9",
        "method": "GET",
        "url": "/search?q=UNION%20SELECT",
        "status": 403,
        "payload": "UNION SELECT",
        "label": "sqli",
    },
    {
        "time": "2026-11-29T10:00:20",
        "ip": "10.0.0.9",
        "method": "GET",
        "url": "/items?id=DROP%20TABLE",
        "status": 500,
        "payload": "DROP TABLE",
        "label": "sqli",
    },
]


def _valid_reply(evidence: list[str]) -> str:
    return json.dumps(
        {
            "event_id": DETECTION["event_id"],
            "risk_level": "high",
            "confidence": 0.94,
            "explanation": "The supplied logs show SQLi patterns from the detected IP.",
            "evidence": evidence,
            "recommended_focus": "Review the search endpoint and database activity.",
        }
    )


def _evidence_lines() -> list[str]:
    return format_evidence_lines(build_evidence(DETECTION, LOGS))


def _enable_llm(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    monkeypatch.setenv("USE_LLM", "true")


def test_valid_reply_is_validated_and_marked_as_llm(monkeypatch) -> None:
    _enable_llm(monkeypatch)
    evidence_lines = _evidence_lines()
    calls: list[tuple[str, str]] = []
    pattern_line = next(line for line in evidence_lines if "matched" in line)

    def fake_call(system_prompt: str, user_prompt: str) -> str:
        calls.append((system_prompt, user_prompt))
        return _valid_reply([pattern_line])

    monkeypatch.setattr(agent, "call_llm", fake_call)

    result = agent.investigate(DETECTION, LOGS)

    assert result.source == "llm"
    assert result.event_id == DETECTION["event_id"]
    assert result.evidence == [pattern_line]
    assert len(calls) == 1
    assert DETECTION["ip"] in calls[0][1]
    assert all(line in calls[0][1] for line in evidence_lines)
    assert "ONLY" in calls[0][0]


def test_invalid_reply_retries_once_then_uses_rules(monkeypatch) -> None:
    _enable_llm(monkeypatch)
    attempts = 0

    def fake_call(system_prompt: str, user_prompt: str) -> str:
        nonlocal attempts
        attempts += 1
        return '{"risk_level":"impossible"}'

    monkeypatch.setattr(agent, "call_llm", fake_call)

    result = agent.investigate(DETECTION, LOGS)

    assert result.source == "rules"
    assert attempts == 2


def test_invented_evidence_is_rejected_and_retried(monkeypatch) -> None:
    _enable_llm(monkeypatch)
    attempts = 0

    def fake_call(system_prompt: str, user_prompt: str) -> str:
        nonlocal attempts
        attempts += 1
        return _valid_reply(["IP 203.0.113.55 sent 999 SQLi payloads."])

    monkeypatch.setattr(agent, "call_llm", fake_call)

    result = agent.investigate(DETECTION, LOGS)

    assert result.source == "rules"
    assert attempts == 2


def test_missing_key_uses_rules_without_calling_gemini(monkeypatch) -> None:
    monkeypatch.setenv("USE_LLM", "true")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    def unexpected_call(system_prompt: str, user_prompt: str) -> str:
        raise AssertionError("Gemini must not be called without an API key")

    monkeypatch.setattr(agent, "call_llm", unexpected_call)

    result = agent.investigate(DETECTION, LOGS)

    assert result.source == "rules"


def test_use_llm_defaults_to_key_presence_and_respects_override(monkeypatch) -> None:
    monkeypatch.delenv("USE_LLM", raising=False)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    assert agent._use_llm("test-key") is True

    monkeypatch.setenv("USE_LLM", "false")
    assert agent._use_llm("test-key") is False
