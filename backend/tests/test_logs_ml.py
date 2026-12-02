"""Tests for backend rules/ML combination and per-IP input windows."""

from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.db import Base
from app.database.models import LogEvent
from app.routes.logs import ML_WINDOW_SIZE, _combine_detections, _recent_ip_window


def test_same_rule_and_ml_label_merges_as_hybrid():
    detections = _combine_detections(
        [{
            "attack_type": "sqli",
            "severity": "high",
            "score": 0.9,
            "reason": "rule matched SQL pattern",
        }],
        {
            "available": True,
            "ml_label": "sqli",
            "ml_score": 0.93,
            "reason": "LSTM found SQL indicators",
            "source": "lstm",
        },
    )

    assert detections == [{
        "attack_type": "sqli",
        "severity": "high",
        "score": 0.93,
        "reason": "rule matched SQL pattern | LSTM found SQL indicators",
        "source": "hybrid",
    }]


def test_ml_below_threshold_keeps_rule_only():
    detections = _combine_detections(
        [{"attack_type": "xss", "severity": "high", "score": 0.9, "reason": "rule"}],
        {"available": True, "ml_label": "xss", "ml_score": 0.4, "reason": "LSTM", "source": "lstm"},
    )

    assert detections == [{
        "attack_type": "xss",
        "severity": "high",
        "score": 0.9,
        "reason": "rule",
        "source": "rules",
    }]


def test_ml_does_not_lower_a_rule_severity():
    detections = _combine_detections(
        [{"attack_type": "sqli", "severity": "critical", "score": 0.9, "reason": "rule"}],
        {
            "available": True,
            "ml_label": "sqli",
            "ml_score": 0.95,
            "reason": "LSTM",
            "source": "lstm",
        },
    )

    assert detections[0]["score"] == 0.95
    assert detections[0]["severity"] == "critical"
    assert detections[0]["source"] == "hybrid"


def test_window_is_recent_per_ip_and_chronological():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    start = datetime(2026, 12, 3, 10, 0, 0)
    try:
        events = [
            LogEvent(
                time=start + timedelta(seconds=index),
                ip="10.0.0.1",
                method="GET",
                url=f"/event/{index}",
                status=200,
                payload="",
                label="must-not-be-sent-to-model",
            )
            for index in range(ML_WINDOW_SIZE + 2)
        ]
        events.append(LogEvent(
            time=start + timedelta(seconds=100),
            ip="10.0.0.2",
            method="GET",
            url="/other-ip",
            status=200,
            payload="",
        ))
        session.add_all(events)
        session.commit()

        window = _recent_ip_window(session, events[-2])

        assert len(window) == ML_WINDOW_SIZE
        assert [item["url"] for item in window] == [
            f"/event/{index}" for index in range(2, ML_WINDOW_SIZE + 2)
        ]
        assert all(item["ip"] == "10.0.0.1" for item in window)
        assert all("label" not in item for item in window)
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
