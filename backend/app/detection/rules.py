"""Simple pattern-based rules for common web attacks."""

import re
from typing import TypedDict
from urllib.parse import unquote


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
