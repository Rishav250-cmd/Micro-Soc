"""Simple pattern-based rules for common web attacks."""

import re
from datetime import datetime, timedelta, timezone
from typing import TypedDict
from urllib.parse import unquote

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.models import LogEvent


# Stateful rule thresholds and time windows.
BRUTE_FORCE_FAILURE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_SECONDS = 60
TRAFFIC_SPIKE_REQUEST_THRESHOLD = 50
TRAFFIC_SPIKE_WINDOW_SECONDS = 10


class DetectionResult(TypedDict):
    """Fields returned when a rule finds an attack indicator."""

    attack_type: str
    severity: str
    score: float
    reason: str


# Each entry contains a regex, a readable pattern name, severity, and score.
SQLI_PATTERNS = [
    (re.compile(r";\s*--", re.IGNORECASE), ";--", "high", 0.9),
    (re.compile(r"'\s*OR\s+1\s*=\s*1\b", re.IGNORECASE), "' OR 1=1", "high", 0.9),
    (re.compile(r"\bUNION\s+SELECT\b", re.IGNORECASE), "UNION SELECT", "critical", 0.98),
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "DROP TABLE", "critical", 0.99),
    (re.compile(r"\bSLEEP\s*\(", re.IGNORECASE), "sleep(", "high", 0.9),
    (re.compile(r"--"), "--", "medium", 0.75),
]

XSS_PATTERNS = [
    (re.compile(r"<\s*script\b", re.IGNORECASE), "<script>", "high", 0.95),
    (re.compile(r"\bonerror\s*=", re.IGNORECASE), "onerror=", "high", 0.9),
    (re.compile(r"\bonload\s*=", re.IGNORECASE), "onload=", "high", 0.9),
    (re.compile(r"\bjavascript\s*:", re.IGNORECASE), "javascript:", "high", 0.9),
    (re.compile(r"<\s*img\b[^>]*\bsrc\s*=", re.IGNORECASE), "<img src=", "medium", 0.8),
    (re.compile(r"\balert\s*\(", re.IGNORECASE), "alert(", "medium", 0.8),
]


def _decoded_text(log: object) -> str:
    """Combine and URL-decode the event URL and payload for matching."""
    url = getattr(log, "url", "")
    payload = getattr(log, "payload", "")
    if isinstance(log, dict):
        url = log.get("url", "")
        payload = log.get("payload", "")
    return unquote(f"{url or ''} {payload or ''}")


def _detect(log: object, patterns: list[tuple[re.Pattern[str], str, str, float]], attack_type: str) -> DetectionResult | None:
    """Return a detection for the first matching pattern, if any."""
    text = _decoded_text(log)
    for regex, pattern_name, severity, score in patterns:
        if regex.search(text):
            return {
                "attack_type": attack_type,
                "severity": severity,
                "score": score,
                "reason": f"The pattern '{pattern_name}' was found in the URL or payload.",
            }
    return None


def detect_sqli(log: object) -> DetectionResult | None:
    """Detect common SQL injection indicators in a log event."""
    return _detect(log, SQLI_PATTERNS, "sql_injection")


def detect_xss(log: object) -> DetectionResult | None:
    """Detect common cross-site scripting indicators in a log event."""
    return _detect(log, XSS_PATTERNS, "xss")


def _log_value(log: object, field: str, default: object = None) -> object:
    """Read a field from either a dictionary or a model-like object."""
    if isinstance(log, dict):
        return log.get(field, default)
    return getattr(log, field, default)


def _event_time(log: object) -> datetime | None:
    """Get the log timestamp as a naive UTC datetime for SQLite queries."""
    value = _log_value(log, "time")
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _current_log_is_saved(db: Session, log: object) -> bool:
    """Check whether the event passed to a rule is already in the database."""
    event_id = _log_value(log, "id")
    if event_id is None:
        return False
    return db.query(LogEvent.id).filter(LogEvent.id == event_id).first() is not None


def detect_brute_force(db: Session, log: object) -> DetectionResult | None:
    """Detect repeated failed requests to login URLs from one IP address."""
    ip = _log_value(log, "ip")
    event_time = _event_time(log)
    url = str(_log_value(log, "url", ""))
    status = _log_value(log, "status")
    if not ip or event_time is None:
        return None

    window_start = event_time - timedelta(seconds=BRUTE_FORCE_WINDOW_SECONDS)
    count = (
        db.query(LogEvent.id)
        .filter(
            LogEvent.ip == ip,
            LogEvent.status.in_([401, 403]),
            func.lower(LogEvent.url).contains("login"),
            LogEvent.time >= window_start,
            LogEvent.time <= event_time,
        )
        .count()
    )

    # Include the incoming log when the caller has not saved it yet.
    if (
        not _current_log_is_saved(db, log)
        and status in (401, 403)
        and "login" in url.lower()
    ):
        count += 1

    if count >= BRUTE_FORCE_FAILURE_THRESHOLD:
        return {
            "attack_type": "brute_force",
            "severity": "high",
            "score": 0.9,
            "reason": (
                f"The same IP had {count} failed login requests within "
                f"{BRUTE_FORCE_WINDOW_SECONDS} seconds."
            ),
        }
    return None


def detect_traffic_spike(db: Session, log: object) -> DetectionResult | None:
    """Detect an unusually high request count from one IP address."""
    ip = _log_value(log, "ip")
    event_time = _event_time(log)
    if not ip or event_time is None:
        return None

    window_start = event_time - timedelta(seconds=TRAFFIC_SPIKE_WINDOW_SECONDS)
    count = (
        db.query(LogEvent.id)
        .filter(
            LogEvent.ip == ip,
            LogEvent.time >= window_start,
            LogEvent.time <= event_time,
        )
        .count()
    )

    # Include the incoming log when the caller has not saved it yet.
    if not _current_log_is_saved(db, log):
        count += 1

    if count > TRAFFIC_SPIKE_REQUEST_THRESHOLD:
        return {
            "attack_type": "traffic_spike",
            "severity": "high",
            "score": 0.9,
            "reason": (
                f"The same IP sent {count} requests within "
                f"{TRAFFIC_SPIKE_WINDOW_SECONDS} seconds."
            ),
        }
    return None


def run_all_rules(db: Session, log: object) -> list[DetectionResult]:
    """Run all four detection rules and return each matching detection."""
    results = [
        detect_sqli(log),
        detect_xss(log),
        detect_brute_force(db, log),
        detect_traffic_spike(db, log),
    ]
    return [result for result in results if result is not None]
