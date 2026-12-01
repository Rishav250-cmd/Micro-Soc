"""Unit tests for the plain MicroSOC response tool functions."""

import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.config import MCP_LIMIT_PER_MINUTE
from app.database.models import ActionLog, Base, BlockedIP, Detection, Incident, LogEvent, RateLimitedIP
from app.mcp import tools
from app.services.incident_service import add_action_log


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine)
    with session_factory() as session:
        yield session
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def make_incident(db: Session) -> Incident:
    event = LogEvent(
        time=datetime(2026, 12, 2, 10, 0),
        ip="192.0.2.10",
        method="GET",
        url="/search",
        status=200,
        payload="' OR 1=1",
    )
    db.add(event)
    db.flush()
    detection = Detection(
        event_id=event.id,
        ip=event.ip,
        attack_type="sql_injection",
        severity="critical",
        score=0.99,
        reason="SQLi rule matched.",
    )
    db.add(detection)
    db.flush()
    incident = Incident(
        code=f"inc_{event.id}",
        event_id=event.id,
        detection_id=detection.id,
        ip=event.ip,
        attack_type=detection.attack_type,
        severity=detection.severity,
        score=detection.score,
        status="open",
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def test_block_ip_success_is_audited_and_updates_incident(db_session: Session) -> None:
    incident = make_incident(db_session)

    result = tools.block_ip(db_session, "203.0.113.10", "confirmed SQLi", incident.code)

    row = db_session.query(BlockedIP).filter_by(ip="203.0.113.10").one()
    saved_incident = db_session.query(Incident).filter_by(code=incident.code).one()
    audit = db_session.query(ActionLog).filter_by(incident_id=incident.code).one()
    assert result.status == "success"
    assert result.simulated is False
    assert row.active is True
    assert row.incident_id == incident.code
    assert saved_incident.action == "block_ip"
    assert saved_incident.status == "executed"
    assert audit.tool == "block_ip"


@pytest.mark.parametrize("ip", ["not-an-ip", "127.0.0.1"])
def test_block_ip_rejects_invalid_and_localhost(db_session: Session, ip: str) -> None:
    incident = make_incident(db_session)

    result = tools.block_ip(db_session, ip, "test reason", incident.code)

    assert result.status == "failed"
    assert db_session.query(BlockedIP).count() == 0
    assert db_session.query(ActionLog).filter_by(incident_id=incident.code).count() == 1
    assert db_session.query(Incident).filter_by(code=incident.code).one().status == "failed"


def test_unknown_incident_returns_failed_and_is_audited(db_session: Session) -> None:
    result = tools.block_ip(db_session, "203.0.113.10", "test reason", "inc_missing")

    assert result.status == "failed"
    assert result.message == "incident not found"
    audit = db_session.query(ActionLog).one()
    assert audit.incident_id == "inc_missing"
    assert audit.result_status == "failed"


def test_repeated_block_is_idempotent_and_reactivates_row(db_session: Session) -> None:
    incident = make_incident(db_session)
    first = tools.block_ip(db_session, "203.0.113.11", "first reason", incident.code)
    row = db_session.query(BlockedIP).filter_by(ip="203.0.113.11").one()
    row.active = False
    db_session.commit()

    second = tools.block_ip(db_session, "203.0.113.11", "updated reason", incident.code)

    assert first.status == second.status == "success"
    assert db_session.query(BlockedIP).filter_by(ip="203.0.113.11").count() == 1
    assert row.active is True
    assert row.reason == "updated reason"
    assert db_session.query(ActionLog).filter_by(incident_id=incident.code).count() == 2


def test_rate_limit_success_uses_configured_default(db_session: Session) -> None:
    incident = make_incident(db_session)

    result = tools.rate_limit_ip(db_session, "203.0.113.12", "slow requests", incident.code)

    row = db_session.query(RateLimitedIP).one()
    assert result.status == "success"
    assert row.limit_per_minute == MCP_LIMIT_PER_MINUTE == 10
    assert row.active is True
    assert db_session.query(ActionLog).one().tool == "rate_limit"


def test_send_alert_writes_console_file_and_action_log(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    incident = make_incident(db_session)
    alerts_file = tmp_path / "alerts.log"
    monkeypatch.setattr(tools, "ALERT_LOG_PATH", alerts_file)

    result = tools.send_alert(db_session, incident.code, "SQLi detected", "critical")

    assert result.status == "success"
    assert "SQLi detected" in capsys.readouterr().out
    assert "SQLi detected" in alerts_file.read_text(encoding="utf-8")
    saved_incident = db_session.query(Incident).filter_by(code=incident.code).one()
    assert saved_incident.action == "alert"
    assert saved_incident.status == "executed"
    assert db_session.query(ActionLog).one().tool == "alert"


def test_generate_report_returns_detection_and_action_history(db_session: Session) -> None:
    incident = make_incident(db_session)
    incident.action = "rate_limit"
    incident.action_reason = "slowed repeat requests"
    incident.approval = "approved"
    db_session.commit()
    add_action_log(
        db_session,
        incident.code,
        "rate_limit",
        {"ip": incident.ip},
        {"status": "success", "message": "limit applied"},
    )

    result = tools.generate_report(db_session, incident.code)

    assert result.status == "success"
    assert result.data["detection"]["reason"] == "SQLi rule matched."
    assert result.data["action_taken"] == "rate_limit"
    assert result.data["approval"] == "approved"
    assert len(result.data["action_logs"]) == 1
    assert db_session.query(ActionLog).filter_by(incident_id=incident.code).count() == 2
