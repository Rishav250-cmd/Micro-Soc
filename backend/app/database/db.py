"""SQLite engine and database session helpers."""

from sqlalchemy import create_engine, inspect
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
