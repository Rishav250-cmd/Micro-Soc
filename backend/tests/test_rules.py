"""Tests for the SQL injection and XSS detection rules."""

import pytest
from datetime import datetime, timedelta
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.db import Base
from app.database.models import LogEvent
from app.detection.rules import (
    detect_brute_force,
    detect_sqli,
    detect_traffic_spike,
    detect_xss,
)


@pytest.fixture
def db_session():
    """Create a fresh in-memory database for each test."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def add_log(db_session, *, ip: str, time: datetime, url: str = "/home", status: int = 200) -> None:
    """Add a stored log event used as rule history."""
    db_session.add(
        LogEvent(
            time=time,
            ip=ip,
            method="GET",
            url=url,
            status=status,
            payload="",
        )
    )
    db_session.commit()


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


def test_detects_brute_force_with_five_failed_logins(db_session) -> None:
    now = datetime(2026, 1, 1, 12, 0, 0)
    for seconds_ago in (50, 40, 30, 20):
        add_log(
            db_session,
            ip="192.0.2.5",
            time=now - timedelta(seconds=seconds_ago),
            url="/login",
            status=401,
        )

    result = detect_brute_force(
        db_session,
        {"ip": "192.0.2.5", "time": now, "url": "/login", "status": 403},
    )

    assert result is not None
    assert result["attack_type"] == "brute_force"


def test_does_not_detect_brute_force_below_threshold(db_session) -> None:
    now = datetime(2026, 1, 1, 12, 0, 0)
    for seconds_ago in (30, 20):
        add_log(
            db_session,
            ip="192.0.2.5",
            time=now - timedelta(seconds=seconds_ago),
            url="/login",
            status=401,
        )

    result = detect_brute_force(
        db_session,
        {"ip": "192.0.2.5", "time": now, "url": "/login", "status": 200},
    )

    assert result is None


def test_detects_traffic_spike_over_fifty_requests(db_session) -> None:
    now = datetime(2026, 1, 1, 12, 0, 0)
    for _ in range(50):
        add_log(db_session, ip="192.0.2.8", time=now - timedelta(seconds=5))

    result = detect_traffic_spike(
        db_session,
        {"ip": "192.0.2.8", "time": now},
    )

    assert result is not None
    assert result["attack_type"] == "traffic_spike"


def test_does_not_detect_traffic_spike_at_fifty_requests(db_session) -> None:
    now = datetime(2026, 1, 1, 12, 0, 0)
    for _ in range(49):
        add_log(db_session, ip="192.0.2.8", time=now - timedelta(seconds=5))

    result = detect_traffic_spike(
        db_session,
        {"ip": "192.0.2.8", "time": now},
    )

    assert result is None
