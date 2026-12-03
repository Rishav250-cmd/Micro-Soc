import time
from collections import defaultdict, deque
from threading import Lock

import numpy as np

from ml import api
from ml import detector as detector_module
from ml.detector import MicroSOCDetector


RULE_RESPONSE = {
    "attack_type": "sql_injection",
    "raw_attack_type": "sql_injection",
    "confidence": 0.96,
    "score": 0.96,
    "probabilities": {
        "normal": 0.0,
        "sql_injection": 0.96,
        "xss": 0.0,
        "brute_force": 0.0,
        "traffic_spike": 0.0,
    },
    "severity": "high",
    "source": "rule",
    "suppressed": False,
    "reason": "matched sql_injection pattern: or 1=1",
}


class FakeRules:
    def __init__(self, hit):
        self.hit = hit

    def check(self, log, timestamp):
        return self.hit if self.hit else (None, 0.0, "")


class FakeScaler:
    def transform(self, features):
        return features


class FakeTensor:
    def __init__(self, values):
        self.values = values

    def numpy(self):
        return self.values


class FakeModel:
    def __init__(self, probabilities):
        self.probabilities = np.asarray(probabilities, dtype=float)
        self.calls = 0

    def __call__(self, window, training=False):
        self.calls += 1
        return FakeTensor(np.asarray([self.probabilities]))


def make_detector(monkeypatch, rule_hit, probabilities):
    monkeypatch.setattr(
        detector_module,
        "extract_features",
        lambda log, timestamp, last_time: (np.asarray([[1.0, 2.0]]), {}),
    )
    detector = MicroSOCDetector.__new__(MicroSOCDetector)
    detector.model = FakeModel(probabilities)
    detector.scaler = FakeScaler()
    detector.classes = ["normal", "sqli", "xss", "brute_force", "traffic_spike"]
    detector.steps = 3
    detector.n_features = 2
    detector.rules = FakeRules(rule_hit)
    detector.ip_last_time = {}
    detector.ip_windows = defaultdict(lambda: deque(maxlen=detector.steps))
    detector.last_alert = {}
    detector.total_logs = 0
    detector.by_class = {label: 0 for label in detector.classes}
    detector.by_source = {"rule": 0, "lstm": 0}
    detector.downgraded_fp = 0
    detector.suppressed_alerts = 0
    detector.total_latency_ms = 0.0
    detector.rule_shadow_count = 0
    detector.rule_shadow_score_sum = 0.0
    detector.rule_shadow_last_score = None
    detector.rule_shadow_lock = Lock()
    monkeypatch.setattr(api, "detector", detector)
    return detector


def request_log():
    return api.LogEntry(
        time="2026-12-03T12:00:00Z",
        ip="192.0.2.10",
        method="POST",
        url="/login",
        status=401,
        payload="admin' OR 1=1--",
    )


def test_rule_hit_adds_lstm_shadow_fields_without_changing_rule_result(monkeypatch):
    hit = ("sql_injection", 0.96, "matched sql_injection pattern: or 1=1")
    detector = make_detector(monkeypatch, hit, [0.1, 0.2, 0.4, 0.2, 0.1])

    result = api.predict(request_log())

    assert {key: result[key] for key in RULE_RESPONSE} == RULE_RESPONSE
    assert result["lstm_checked"] is True
    assert result["lstm_score"] == 0.4
    assert result["lstm_label"] == "xss"
    assert detector.model.calls == 1


def test_lstm_path_has_no_shadow_fields(monkeypatch):
    detector = make_detector(monkeypatch, None, [0.7, 0.1, 0.1, 0.05, 0.05])

    result = api.predict(request_log())

    assert result["source"] == "lstm"
    assert result["attack_type"] == "normal"
    assert "lstm_checked" not in result
    assert "lstm_score" not in result
    assert "lstm_label" not in result
    assert detector.model.calls == 1


def test_rule_hit_normal_shadow_uses_one_minus_normal_probability(monkeypatch):
    hit = ("sql_injection", 0.96, "matched sql_injection pattern: or 1=1")
    make_detector(monkeypatch, hit, [0.8, 0.05, 0.05, 0.05, 0.05])

    result = api.predict(request_log())

    assert result["lstm_checked"] is True
    assert result["lstm_score"] == 0.2
    assert result["lstm_label"] == "normal"


def test_disabled_setting_skips_rule_hit_shadow_scoring(monkeypatch):
    hit = ("sql_injection", 0.96, "matched sql_injection pattern: or 1=1")
    detector = make_detector(monkeypatch, hit, [0.1, 0.2, 0.4, 0.2, 0.1])
    monkeypatch.setattr(api, "SCORE_WITH_LSTM_ON_RULE_HIT", False)

    result = api.predict(request_log())

    assert {key: result[key] for key in RULE_RESPONSE} == RULE_RESPONSE
    assert "lstm_checked" not in result
    assert detector.model.calls == 0


def test_shadow_timeout_returns_unchanged_rule_result(monkeypatch):
    hit = ("sql_injection", 0.96, "matched sql_injection pattern: or 1=1")
    detector = make_detector(monkeypatch, hit, [0.1, 0.2, 0.4, 0.2, 0.1])
    monkeypatch.setattr(api, "RULE_HIT_LSTM_TIMEOUT_SECONDS", 0.01)

    def slow_shadow_score(window):
        time.sleep(0.1)
        return {"lstm_checked": True, "lstm_score": 0.4, "lstm_label": "xss"}

    monkeypatch.setattr(detector, "score_rule_shadow_window", slow_shadow_score)
    started = time.perf_counter()
    result = api.predict(request_log())
    elapsed = time.perf_counter() - started

    assert {key: result[key] for key in RULE_RESPONSE} == RULE_RESPONSE
    assert "lstm_checked" not in result
    assert elapsed < 0.08
