"""SQLite engine and database session helpers."""

import ipaddress

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = "sqlite:///./microsoc.db"

# SQLite needs this option when connections are used by FastAPI request threads.
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def ensure_log_status_columns() -> None:
    """Add log flags to existing SQLite databases created before those fields."""
    inspector = inspect(engine)
    if "log_events" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("log_events")}
    with engine.begin() as connection:
        if "blocked" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE log_events ADD COLUMN blocked BOOLEAN NOT NULL DEFAULT 0"
            )
        if "rate_limited" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE log_events ADD COLUMN rate_limited BOOLEAN NOT NULL DEFAULT 0"
            )


def ensure_incident_agent_columns() -> None:
    """Add agent execution fields to existing SQLite databases."""
    inspector = inspect(engine)
    if "incidents" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("incidents")}
    with engine.begin() as connection:
        if "action_result" not in columns:
            connection.exec_driver_sql("ALTER TABLE incidents ADD COLUMN action_result JSON")
        if "agent_started" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE incidents ADD COLUMN agent_started BOOLEAN NOT NULL DEFAULT 0"
            )


def ensure_failed_agent_review_queue() -> None:
    """Queue unfinished high-risk incidents for review without executing actions."""
    tables = set(inspect(engine).get_table_names())
    if not {"incidents", "blocked_ips", "action_logs"}.issubset(tables):
        return
    columns = {column["name"] for column in inspect(engine).get_columns("incidents")}
    if not {"agent_started", "action_result"}.issubset(columns):
        return

    with engine.begin() as connection:
        connection.exec_driver_sql(
            "UPDATE incidents "
            "SET action = 'block_ip', approval = 'pending', status = 'pending_approval', "
            "action_reason = 'The response agent failed before completing its recommendation. "
            "Review the proposed IP block. Previous agent error: ' || COALESCE(action_reason, ''), "
            "action_result = '{\"status\":\"awaiting_approval\",\"source\":\"backend_fallback\","
            "\"message\":\"Analyst review is required before this fallback action.\"}' "
            "WHERE agent_started = 1 AND status = 'failed' AND approval = 'not_required' "
            "AND action IS NULL AND severity IN ('high', 'critical') AND score >= 0.8 "
            "AND action_result IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM action_logs log "
            "WHERE log.incident_id = incidents.code AND log.result_status = 'success') "
            "AND NOT EXISTS (SELECT 1 FROM blocked_ips blocked "
            "WHERE blocked.incident_id = incidents.code AND blocked.active = 1)"
        )

        # Agent runs are intentionally capped. Also queue high-risk incidents
        # left open by that cap, and open runs orphaned by a backend restart.
        review_rows = connection.execute(
            text(
                "SELECT code, ip FROM incidents "
                "WHERE status = 'open' AND approval = 'not_required' AND action IS NULL "
                "AND action_result IS NULL AND severity IN ('high', 'critical') AND score >= 0.8"
            )
        ).all()
        for code, address in review_rows:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            connection.execute(
                text(
                    "UPDATE incidents SET action = 'block_ip', approval = 'pending', "
                    "status = 'pending_approval', "
                    "action_reason = 'The response-agent run limit was reached or its run was interrupted. "
                    "Review the proposed IP block.', "
                    "action_result = :result WHERE code = :code AND status = 'open' "
                    "AND approval = 'not_required' AND action_result IS NULL"
                ),
                {
                    "code": code,
                    "result": '{"status":"awaiting_approval","source":"backend_fallback",'
                    '"requested_action":"block_ip","message":"Analyst review is required before this action."}',
                },
            )

        pending_rows = connection.execute(
            text(
                "SELECT code, ip FROM incidents "
                "WHERE approval = 'pending' AND status = 'pending_approval'"
            )
        ).all()
        for code, address in pending_rows:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                connection.execute(
                    text(
                        "UPDATE incidents SET approval = 'not_required', status = 'failed', "
                        "action = NULL, action_result = :result, "
                        "action_reason = 'Cannot propose a response action: invalid source IP.' "
                        "WHERE code = :code AND approval = 'pending'"
                    ),
                    {
                        "code": code,
                        "result": '{"status":"failed","message":"Invalid source IP; no action was proposed."}',
                    },
                )


def ensure_detection_ml_columns() -> None:
    """Add ML metadata and normalize detection sources in existing SQLite databases."""
    inspector = inspect(engine)
    if "detections" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("detections")}
    with engine.begin() as connection:
        if "ml_score" not in columns:
            connection.exec_driver_sql("ALTER TABLE detections ADD COLUMN ml_score FLOAT")
        if "ml_label" not in columns:
            connection.exec_driver_sql("ALTER TABLE detections ADD COLUMN ml_label VARCHAR")
        if "source" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE detections ADD COLUMN source VARCHAR NOT NULL DEFAULT 'rule'"
            )
        # Prior hybrid rows used the rule as the primary detection. Clear the
        # attached model metadata so averages remain LSTM-only.
        connection.exec_driver_sql(
            "UPDATE detections SET ml_score = NULL, ml_label = NULL WHERE source = 'hybrid'"
        )
        connection.exec_driver_sql(
            "UPDATE detections SET source = CASE "
            "WHEN source IN ('rule', 'rules') THEN 'rule' "
            "WHEN source IN ('ml', 'lstm') THEN 'ml' "
            # Old combined rows used the backend rule's attack_type as the
            # primary result, so keep them under the rule source.
            "WHEN source = 'hybrid' THEN 'rule' "
            "ELSE 'rule' END"
        )


def get_db():
    """Provide a database session and close it after the request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
