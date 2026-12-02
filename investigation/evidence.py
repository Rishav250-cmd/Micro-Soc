"""Build short, factual summaries from logs related to a detection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote


ATTACK_TYPES = {"sqli", "xss", "brute_force", "traffic_spike"}
ATTACK_NAMES = {
    "sqli": "SQLi",
    "xss": "XSS",
    "brute_force": "brute-force",
    "traffic_spike": "traffic-spike",
}
PATTERNS = {
    "sqli": ("UNION SELECT", "DROP TABLE", "SLEEP(", "OR 1=1"),
    "xss": ("<script", "onerror=", "onload=", "javascript:", "<svg"),
}


def build_evidence(
    detection: Any,
    related_logs: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Return facts calculated from same-IP logs and the supplied detection."""
    ip = _value(detection, "ip")
    attack_type = _value(detection, "attack_type")
    logs = [log for log in (related_logs or []) if log.get("ip") == ip]

    timed_logs = [(log, _parse_time(log.get("time"))) for log in logs]
    valid_times = [event_time for _, event_time in timed_logs if event_time is not None]
    first_time = min(valid_times) if valid_times else None
    last_time = max(valid_times) if valid_times else None
    span = (last_time - first_time).total_seconds() if first_time and last_time else None

    if last_time is None:
        requests_in_last_60s = None
    else:
        requests_in_last_60s = sum(
            1
            for _, event_time in timed_logs
            if event_time is not None and 0 <= (last_time - event_time).total_seconds() <= 60
        )

    failed_login_count = sum(
        1
        for log in logs
        if "login" in str(log.get("url", "")).lower()
        and _int_or_none(log.get("status")) in (401, 403)
    )

    attack_types = {
        str(log.get("label")).lower()
        for log in logs
        if str(log.get("label", "")).lower() in ATTACK_TYPES
    }
    status_code_breakdown: dict[str, int] = {}
    for log in logs:
        status = _int_or_none(log.get("status"))
        if status is not None:
            key = str(status)
            status_code_breakdown[key] = status_code_breakdown.get(key, 0) + 1

    urls = _unique_examples(log.get("url") for log in logs)
    payloads = _unique_examples(log.get("payload") for log in logs)
    matched_patterns = _matched_patterns(logs, attack_type)
    matching_attack_requests = sum(
        1 for log in logs if _matches_attack(log, attack_type)
    )

    return {
        "ip": ip,
        "attack_type": attack_type,
        "total_requests_from_ip": len(logs),
        "requests_in_last_60s": requests_in_last_60s,
        "failed_login_count": failed_login_count,
        "distinct_urls": len({str(log.get("url")) for log in logs if log.get("url") is not None}),
        "distinct_attack_types_for_ip": len(attack_types),
        "first_seen": first_time.isoformat() if first_time else None,
        "last_seen": last_time.isoformat() if last_time else None,
        "time_span_seconds": span,
        "matched_patterns": matched_patterns,
        "status_code_breakdown": status_code_breakdown,
        "example_urls": urls[:3],
        "example_payloads": payloads[:3],
        "matching_attack_requests": matching_attack_requests,
        "limited_evidence": not bool(logs),
    }


def format_evidence_lines(evidence: dict[str, Any]) -> list[str]:
    """Turn computed evidence values into short sentences with numeric facts."""
    ip = evidence.get("ip") or "Unknown IP"
    attack_type = evidence.get("attack_type")
    lines = [f"IP {ip} has {evidence['total_requests_from_ip']} related requests."]

    recent = evidence.get("requests_in_last_60s")
    if recent is not None:
        lines.append(f"IP {ip} has {recent} requests in the last 60 seconds.")

    lines.append(f"IP {ip} has {evidence['failed_login_count']} failed login requests.")
    lines.append(f"IP {ip} requested {evidence['distinct_urls']} distinct URLs.")
    lines.append(
        f"IP {ip} has {evidence['distinct_attack_types_for_ip']} distinct labeled attack types."
    )

    matching = evidence.get("matching_attack_requests", 0)
    if attack_type in ATTACK_NAMES:
        label = ATTACK_NAMES[attack_type]
        unit = "requests"
        if attack_type in ("sqli", "xss"):
            unit = "payload requests"
        elif attack_type == "brute_force":
            unit = "failed login requests"
        span = evidence.get("time_span_seconds")
        if span is not None:
            lines.append(
                f"IP {ip} has {matching} {label} {unit} across {span:g} seconds."
            )
        else:
            lines.append(f"IP {ip} has {matching} {label} {unit}.")

    patterns = evidence.get("matched_patterns", [])
    if patterns:
        lines.append(f"IP {ip} matched {len(patterns)} payload or URL patterns: {', '.join(patterns)}.")

    breakdown = evidence.get("status_code_breakdown", {})
    for code, count in sorted(breakdown.items()):
        lines.append(f"IP {ip} received {count} responses with status {code}.")

    if evidence.get("first_seen") and evidence.get("last_seen"):
        lines.append(f"IP {ip} was seen across {evidence['time_span_seconds']:g} seconds.")
    if evidence.get("limited_evidence"):
        lines.append("0 related logs were available, so evidence is limited.")
    return lines


def _value(source: Any, key: str) -> Any:
    return source.get(key) if isinstance(source, dict) else getattr(source, key, None)


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _unique_examples(values: Any) -> list[str]:
    examples: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value is None or not str(value):
            continue
        text = str(value)
        if text not in seen:
            seen.add(text)
            examples.append(text)
    return examples[:3]


def _matched_patterns(logs: list[dict[str, Any]], attack_type: Any) -> list[str]:
    patterns = PATTERNS.get(attack_type, tuple(item for group in PATTERNS.values() for item in group))
    content = unquote(" ".join(f"{log.get('url', '')} {log.get('payload', '')}" for log in logs)).lower()
    matched = [pattern for pattern in patterns if pattern.lower() in content]
    return ["<script>" if pattern == "<script" else pattern for pattern in matched]


def _matches_attack(log: dict[str, Any], attack_type: Any) -> bool:
    if attack_type not in ATTACK_TYPES:
        return False
    if str(log.get("label", "")).lower() == attack_type:
        return True
    content = unquote(f"{log.get('url', '')} {log.get('payload', '')}").lower()
    if attack_type in PATTERNS:
        return any(pattern.lower() in content for pattern in PATTERNS[attack_type])
    if attack_type == "brute_force":
        return "login" in str(log.get("url", "")).lower() and _int_or_none(log.get("status")) in (401, 403)
    # Logs supplied for a traffic-spike detection are the observations being counted.
    return True
