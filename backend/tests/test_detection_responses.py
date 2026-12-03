"""Tests for source-aware detection and incident endpoints."""

from datetime import datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.db import Base, get_db
from app.database.models import Detection, Incident, LogEvent
from app.routes import detections, incidents


@pytest.fixture
def response_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    app = FastAPI()
    app.include_router(detections.router, prefix="/detections")
    app.include_router(incidents.router, prefix="/incidents")

    def override_get_db():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db

    with sessions() as db:
        for index, (source, ml_score, ml_label) in enumerate((
            ("rule", None, None),
            ("ml", 0.7, "xss"),
        ), start=1):
            event = LogEvent(
                time=datetime(2026, 12, 3, 10, index),
                ip=f"198.51.100.{index}",
                method="GET",
                url="/sample",
                status=200,
                payload="",
            )
            db.add(event)
            db.flush()
            detection = Detection(
                event_id=event.id,
                ip=event.ip,
                attack_type=ml_label or "sqli",
                severity="high",
                score=ml_score or 0.9,
                reason="test detection",
                ml_score=ml_score,
                ml_label=ml_label,
                source=source,
            )
            db.add(detection)
            db.flush()
            db.add(Incident(
                code=f"inc_{event.id}",
                event_id=event.id,
                detection_id=detection.id,
                ip=event.ip,
                attack_type=detection.attack_type,
                severity=detection.severity,
                score=detection.score,
            ))
        db.commit()

    with TestClient(app) as client:
        yield client
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_detection_and_incident_endpoints_return_ml_fields_and_filter_source(response_client):
    detections_response = response_client.get("/detections", params={"source": "ml"})
    incidents_response = response_client.get("/incidents", params={"source": "ml"})
    incident_detail = response_client.get("/incidents/inc_2")

    assert detections_response.status_code == 200
    assert len(detections_response.json()) == 1
    assert detections_response.json()[0]["ml_score"] == 0.7
    assert detections_response.json()[0]["ml_label"] == "xss"
    assert detections_response.json()[0]["source"] == "ml"
    assert incidents_response.status_code == 200
    assert len(incidents_response.json()) == 1
    assert incidents_response.json()[0]["ml_score"] == 0.7
    assert incidents_response.json()[0]["ml_label"] == "xss"
    assert incidents_response.json()[0]["source"] == "ml"
    assert incident_detail.json()["ml_score"] == 0.7
    assert incident_detail.json()["ml_label"] == "xss"
    assert incident_detail.json()["source"] == "ml"


def test_old_rule_rows_are_null_safe_and_stats_include_sources(response_client):
    detection = response_client.get("/detections", params={"source": "rule"}).json()[0]
    stats = response_client.get("/incidents/stats").json()

    assert detection["ml_score"] is None
    assert detection["ml_label"] is None
    assert detection["source"] == "rule"
    assert stats["by_source"] == {"rule": 1, "ml": 1}
    assert stats["avg_ml_score"] == 0.7


def test_source_filter_rejects_unknown_values(response_client):
    assert response_client.get("/detections", params={"source": "lstm"}).status_code == 422
    assert response_client.get("/incidents", params={"source": "rules"}).status_code == 422
    assert response_client.get("/incidents", params={"source": "hybrid"}).status_code == 422
