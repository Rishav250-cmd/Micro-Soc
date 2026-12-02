"""Tests for ML service status reporting."""

from datetime import datetime

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import ML_ENABLED, ML_MODE, ML_THRESHOLD, ML_URL
from app.routes import ml


class MockResponse:
    status_code = 200

    @property
    def is_success(self):
        return self.status_code < 400


def make_client():
    app = FastAPI()
    app.include_router(ml.router, prefix="/ml")
    return TestClient(app)


def test_ml_status_reports_settings_and_reachable_service(monkeypatch):
    calls = []
    monkeypatch.setattr(ml.httpx, "get", lambda *args, **kwargs: calls.append((args, kwargs)) or MockResponse())

    with make_client() as client:
        response = client.get("/ml/status")

    body = response.json()
    assert response.status_code == 200
    assert body["enabled"] is ML_ENABLED
    assert body["reachable"] is True
    assert body["url"] == ML_URL
    assert body["mode"] == ML_MODE
    assert body["threshold"] == ML_THRESHOLD
    assert isinstance(datetime.fromisoformat(body["last_checked"]), datetime)
    assert calls[0][0][0] == f"{ML_URL}/health"
    assert calls[0][1]["timeout"] == 1.0


def test_ml_status_reports_unreachable_without_raising(monkeypatch):
    def fail(*args, **kwargs):
        raise httpx.ConnectError("service stopped")

    monkeypatch.setattr(ml.httpx, "get", fail)

    with make_client() as client:
        response = client.get("/ml/status")

    assert response.status_code == 200
    assert response.json()["reachable"] is False
    assert response.json()["last_checked"]
