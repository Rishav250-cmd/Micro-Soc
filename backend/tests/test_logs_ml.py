"""Tests for backend rules/ML combination and per-IP input windows."""

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import ML_THRESHOLD
from app.database import db as db_module
from app.database.db import Base, get_db
from app.database.models import Detection, Incident, LogEvent
from app.detection.classifier import combine
from app.routes import logs
from app.routes.logs import ML_WINDOW_SIZE, _recent_ip_window


def test_rule_and_high_ml_score_create_one_hybrid_detection():
    detection = combine(
        [{"attack_type": "sqli", "severity": "high", "score": 0.9, "reason": "SQL rule"}],
        {"available": True, "ml_label": "xss", "ml_score": 0.93, "reason": "LSTM reason"},
    )

    assert detection == {
        "attack_type": "sqli",
        "severity": "critical",
        "score": 0.93,
        "reason": "SQL rule | LSTM flagged xss: LSTM reason",
        "ml_score": 0.93,
        "ml_label": "xss",
        "source": "hybrid",
    }


def test_rule_and_low_ml_score_records_disagreement():
    detection = combine(
        [{"attack_type": "xss", "severity": "high", "score": 0.9, "reason": "XSS rule"}],
        {"available": True, "ml_label": "normal", "ml_score": 0.4, "reason": "normal traffic"},
    )

    assert detection["source"] == "rule"
    assert detection["reason"] == "XSS rule | model disagreed (LSTM label: normal, score: 0.40)"
    assert detection["ml_score"] == 0.4
    assert detection["ml_label"] == "normal"


def test_rule_severity_stays_at_critical():
    detection = combine(
        [{"attack_type": "sqli", "severity": "critical", "score": 0.9, "reason": "rule"}],
        {"available": True, "ml_label": "sqli", "ml_score": 0.95, "reason": "model"},
    )

    assert detection["score"] == 0.95
    assert detection["severity"] == "critical"
    assert detection["source"] == "hybrid"


def test_ml_only_detection_is_capped_at_high():
    detection = combine(
        [],
        {"available": True, "ml_label": "sqli", "ml_score": ML_THRESHOLD, "reason": "pattern"},
    )

    assert detection["attack_type"] == "sqli"
    assert detection["severity"] == "high"
    assert detection["source"] == "ml"
    assert detection["reason"] == "LSTM flagged sqli: pattern"


def test_low_or_normal_ml_result_without_rule_creates_nothing():
    assert combine([], {"available": True, "ml_label": "xss", "ml_score": 0.2}) is None
    assert combine([], {"available": True, "ml_label": "normal", "ml_score": 0.9}) is None


def test_unavailable_ml_keeps_rule_as_rule_with_empty_ml_fields():
    detection = combine(
        [{"attack_type": "sqli", "severity": "high", "score": 0.9, "reason": "SQL rule"}],
        {"available": False},
    )

    assert detection["source"] == "rule"
    assert detection["ml_score"] is None
    assert detection["ml_label"] is None


@pytest.fixture
def log_api(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(logs, "SessionLocal", test_sessions)
    monkeypatch.setattr(logs, "AUTO_RUN_AGENT", False)

    app = FastAPI()
    app.include_router(logs.router, prefix="/logs")

    def override_get_db():
        with test_sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, test_sessions
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_sqli_log_persists_one_hybrid_detection(log_api, monkeypatch):
    client, test_sessions = log_api
    monkeypatch.setattr(
        logs,
        "get_ml_result",
        lambda window: {"available": True, "ml_label": "sqli", "ml_score": 0.8, "reason": "LSTM SQL signal"},
    )

    response = client.post("/logs", json={
        "time": "2026-12-03T10:00:00Z",
        "ip": "198.51.100.1",
        "method": "GET",
        "url": "/search",
        "status": 200,
        "payload": "' OR 1=1",
    })

    assert response.status_code == 200
    with test_sessions() as db:
        detections = db.query(Detection).all()
        assert len(detections) == 1
        assert detections[0].ml_score == 0.8
        assert detections[0].ml_label == "sqli"
        assert detections[0].source == "hybrid"
        assert db.query(Incident).count() == 1


def test_ml_unavailable_keeps_log_intake_and_rule_detection(log_api, monkeypatch):
    client, test_sessions = log_api
    monkeypatch.setattr(logs, "get_ml_result", lambda window: {"available": False})

    response = client.post("/logs", json={
        "time": "2026-12-03T10:00:00Z",
        "ip": "198.51.100.2",
        "method": "GET",
        "url": "/search",
        "status": 200,
        "payload": "' OR 1=1",
    })

    assert response.status_code == 200
    with test_sessions() as db:
        detections = db.query(Detection).all()
        assert len(detections) == 1
        assert detections[0].source == "rule"
        assert detections[0].ml_score is None
        assert detections[0].ml_label is None
        assert db.query(Incident).count() == 1


def test_detection_migration_adds_ml_columns_and_normalizes_sources(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE detections (id INTEGER PRIMARY KEY, source VARCHAR NOT NULL DEFAULT 'rules')"
        ))
        connection.execute(text(
            "INSERT INTO detections (source) VALUES ('rules'), ('lstm'), ('hybrid')"
        ))
    monkeypatch.setattr(db_module, "engine", engine)

    db_module.ensure_detection_ml_columns()
    db_module.ensure_detection_ml_columns()

    columns = {column["name"] for column in inspect(engine).get_columns("detections")}
    with engine.connect() as connection:
        sources = connection.execute(text("SELECT source FROM detections ORDER BY id")).scalars().all()
    assert {"ml_score", "ml_label", "source"}.issubset(columns)
    assert sources == ["rule", "ml", "hybrid"]
    engine.dispose()


def test_detection_migration_adds_rule_source_when_missing(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE detections (id INTEGER PRIMARY KEY)"))
    monkeypatch.setattr(db_module, "engine", engine)

    db_module.ensure_detection_ml_columns()

    with engine.begin() as connection:
        connection.execute(text("INSERT INTO detections DEFAULT VALUES"))
        source = connection.execute(text("SELECT source FROM detections")).scalar_one()
    assert source == "rule"
    engine.dispose()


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
