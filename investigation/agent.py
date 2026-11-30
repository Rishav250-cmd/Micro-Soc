"""Rule-based MicroSOC investigation summaries, ready for a future LLM step."""

from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from investigation.schemas import AttackType, DetectionIn, InvestigationOut, Severity


ATTACK_NAMES = {
    "sqli": "SQLi",
    "xss": "XSS",
    "brute_force": "brute-force",
    "traffic_spike": "traffic-spike",
}

ATTACK_MARKERS = {
    "sqli": [
        ("union select", "UNION SELECT"),
        ("drop table", "DROP TABLE"),
        ("sleep(", "SLEEP()"),
        ("or 1=1", "OR 1=1"),
    ],
    "xss": [
        ("<script", "<script>"),
        ("onerror=", "onerror="),
        ("onload=", "onload="),
        ("javascript:", "javascript:"),
        ("<svg", "<svg>"),
    ],
    "brute_force": [],
    "traffic_spike": [],
}

RECOMMENDED_FOCUS = {
    "sqli": "Review the targeted endpoint, database activity, and input parameterization.",
    "xss": "Review where the submitted content is rendered and verify output encoding.",
    "brute_force": "Review login outcomes and targeted accounts; consider rate limiting the source IP.",
    "traffic_spike": "Review request volume, service health, and whether rate limiting is needed.",
}

RISK_ORDER: list[Severity] = ["low", "medium", "high", "critical"]


def investigate(
    detection: DetectionIn | dict[str, Any],
    related_logs: list[dict[str, Any]] | None = None,
) -> InvestigationOut:
    """Use detection details and same-IP log evidence to assess risk."""
    if not isinstance(detection, DetectionIn):
        detection = DetectionIn.model_validate(detection)

    logs = related_logs or []
    same_ip_logs = [log for log in logs if log.get("ip") == detection.ip]
    matching_logs = [log for log in same_ip_logs if _matches_attack(log, detection.attack_type)]
    score = detection.score
    risk_level = _risk_level(detection.severity, score, len(matching_logs))

    evidence = [f"Detection reason: {detection.reason}"]
    evidence.append(f"Detection severity: {detection.severity}; confidence score: {score:.2f}.")
    evidence.append(f"Related log events from IP {detection.ip}: {len(same_ip_logs)}.")

    attack_detail = _attack_evidence(detection, matching_logs)
    evidence.append(attack_detail)

    return InvestigationOut(
        event_id=detection.event_id,
        risk_level=risk_level,
        confidence=score,
        explanation=attack_detail,
        evidence=evidence,
        recommended_focus=RECOMMENDED_FOCUS[detection.attack_type],
    )


def _matches_attack(log: dict[str, Any], attack_type: AttackType) -> bool:
    """Return whether a log supports the selected attack type."""
    content = unquote(f"{log.get('url', '')} {log.get('payload', '')}").lower()
    if attack_type in ("sqli", "xss"):
        return log.get("label") == attack_type or any(
            marker in content for marker, _ in ATTACK_MARKERS[attack_type]
        )
    if attack_type == "brute_force":
        try:
            status = int(log.get("status", 0))
        except (TypeError, ValueError):
            return False
        return "login" in str(log.get("url", "")).lower() and status in (401, 403)
    return True  # A traffic-spike investigation counts all same-IP requests.


def _attack_evidence(detection: DetectionIn, logs: list[dict[str, Any]]) -> str:
    """Describe matching evidence, including count and time window when available."""
    name = ATTACK_NAMES[detection.attack_type]
    if not logs:
        return f"No related {name} log entries were provided; the assessment relies on the detection reason."

    times = [_event_time(log.get("time")) for log in logs]
    times = [value for value in times if value is not None]

    if detection.attack_type == "brute_force":
        if not times:
            return (
                f"IP {detection.ip} has {len(logs)} failed login log entries; "
                "timestamps were unavailable to verify the 60-second window."
            )
        count, seconds = _max_count_in_window(times, 60)
        return f"IP {detection.ip} sent {count} failed login requests in {_format_seconds(seconds)} seconds."

    if detection.attack_type == "traffic_spike":
        if not times:
            return (
                f"IP {detection.ip} has {len(logs)} related requests; "
                "timestamps were unavailable to verify the 10-second window."
            )
        count, seconds = _max_count_in_window(times, 10)
        return (
            f"IP {detection.ip} sent {count} requests in {_format_seconds(seconds)} seconds "
            "across the related logs."
        )

    count = len(logs)
    if times:
        seconds = (max(times) - min(times)).total_seconds()
        marker = _find_marker(logs, detection.attack_type)
        if marker:
            return (
                f"IP {detection.ip} sent {count} {name} payloads in {_format_seconds(seconds)} seconds, "
                f"matching {marker}."
            )
        return f"IP {detection.ip} sent {count} {name} payloads in {_format_seconds(seconds)} seconds."

    marker = _find_marker(logs, detection.attack_type)
    suffix = f", matching {marker}" if marker else ""
    return f"IP {detection.ip} sent {count} {name} payloads{suffix}."


def _find_marker(logs: list[dict[str, Any]], attack_type: AttackType) -> str | None:
    """Find the first configured payload marker present in the related logs."""
    content = " ".join(
        unquote(f"{log.get('url', '')} {log.get('payload', '')}").lower()
        for log in logs
    )
    for marker, display in ATTACK_MARKERS[attack_type]:
        if marker in content:
            return display
    return None


def _max_count_in_window(times: list[datetime], window_seconds: int) -> tuple[int, float]:
    """Find the largest event count whose first and last times fit the window."""
    ordered_times = sorted(times)
    if not ordered_times:
        return 0, window_seconds

    best_count = 1
    best_span = 0.0
    left = 0
    for right, event_time in enumerate(ordered_times):
        while (event_time - ordered_times[left]).total_seconds() > window_seconds:
            left += 1
        count = right - left + 1
        span = (event_time - ordered_times[left]).total_seconds()
        if count > best_count:
            best_count = count
            best_span = span
    return best_count, best_span


def _format_seconds(seconds: float) -> str:
    """Format a duration without unnecessary trailing decimal zeroes."""
    return f"{seconds:g}"


def _event_time(value: Any) -> datetime | None:
    """Parse ISO timestamps, normalizing timezone-aware values to UTC."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _risk_level(severity: Severity, score: float, matching_count: int) -> Severity:
    """Adjust reported severity using confidence and repeated supporting logs."""
    severity_index = RISK_ORDER.index(severity)
    if score < 0.35:
        severity_index = min(severity_index, RISK_ORDER.index("medium"))
    elif score >= 0.85 and matching_count >= 5:
        severity_index = min(severity_index + 1, len(RISK_ORDER) - 1)
    return RISK_ORDER[severity_index]


def call_llm(
    detection: DetectionIn,
    related_logs: list[dict[str, Any]] | None = None,
) -> InvestigationOut:
    """DAY 2 LLM HOOK: replace this placeholder with a structured model call."""
    raise NotImplementedError("The LLM investigation step is planned for Day 2.")
