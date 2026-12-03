"""Tests for the ML classifier HTTP client."""

import httpx

from app.detection import classifier


class MockResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def test_ml_success_uses_varish_anomaly_score(monkeypatch):
    calls = []
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(classifier, "ML_MODE", "stateful")
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: calls.append((args, kwargs)) or MockResponse({
            "attack_type": "sql_injection",
            "confidence": 0.96,
            "score": 0.68,
            "probabilities": {"sql_injection": 0.74},
            "reason": "SQL pattern",
            "source": "lstm",
        }),
    )

    result = classifier.get_ml_result({"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"})

    assert result == {
        "available": True,
        "ml_label": "sqli",
        "ml_score": 0.68,
        "reason": "SQL pattern",
        "source": "lstm",
    }
    assert calls[0][0][0].endswith("/predict")
    assert calls[0][1]["params"] == {"use_rules": "true"}
    assert calls[0][1]["json"] == {"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"}
    assert calls[0][1]["timeout"] == classifier.ML_TIMEOUT


def test_normal_uses_one_minus_confidence(monkeypatch):
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: MockResponse({
            "attack_type": "normal",
            "confidence": 0.92,
            "score": 0.08,
            "source": "lstm",
        }),
    )

    result = classifier.get_ml_result({"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"})

    assert result["ml_score"] == 0.08
    assert result["ml_label"] == "normal"


def test_list_reason_and_misspelled_source_are_supported(monkeypatch):
    calls = []
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(classifier, "ML_MODE", "stateless")
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: calls.append((args, kwargs)) or MockResponse({
            "attack_type": "xss",
            "confidence": 0.8,
            "probabilities": {"xss": 0.63},
            "reason": ["script tag", "untrusted input"],
            "souce": "lstm",
        }),
    )

    result = classifier.get_ml_result([{"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"}])

    assert result["available"] is True
    assert result["ml_score"] == 0.63
    assert result["reason"] == "script tag; untrusted input"
    assert result["source"] == "lstm"
    assert calls[0][0][0].endswith("/predict_stateless")
    assert calls[0][1]["json"] == {"logs": [{"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"}]}


def test_stateful_mode_sends_only_the_current_log_from_a_window(monkeypatch):
    calls = []
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(classifier, "ML_MODE", "stateful")
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: calls.append((args, kwargs)) or MockResponse({
            "attack_type": "normal",
            "confidence": 0.9,
            "source": "lstm",
        }),
    )
    first = {"time": "2026-12-02T10:00:00Z", "ip": "10.0.0.1"}
    current = {"time": "2026-12-02T10:00:01Z", "ip": "10.0.0.1"}

    classifier.get_ml_result([first, current])

    assert calls[0][0][0].endswith("/predict")
    assert calls[0][1]["json"] == current


def test_timeout_returns_unavailable_and_does_not_raise(monkeypatch):
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: (_ for _ in ()).throw(httpx.TimeoutException("late")),
    )

    assert classifier.get_ml_result({"ip": "10.0.0.1"}) == {"available": False}


def test_disabled_ml_does_not_make_http_call(monkeypatch):
    monkeypatch.setattr(classifier, "ML_ENABLED", False)
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected HTTP call")),
    )

    assert classifier.get_ml_result({"ip": "10.0.0.1"}) == {"available": False}


def test_varish_rule_source_is_accepted(monkeypatch):
    monkeypatch.setattr(classifier, "ML_ENABLED", True)
    monkeypatch.setattr(
        classifier.httpx,
        "post",
        lambda *args, **kwargs: MockResponse({
            "attack_type": "xss",
            "confidence": 0.96,
            "score": 0.96,
            "reason": "rule matched",
            "source": "rule",
            "lstm_checked": True,
            "lstm_score": 0.63,
            "lstm_label": "xss",
        }),
    )

    result = classifier.get_ml_result({"ip": "10.0.0.1"})
    assert result["available"] is True
    assert result["source"] == "rule"
    assert result["ml_label"] == "xss"
    assert result["ml_score"] == 0.63
