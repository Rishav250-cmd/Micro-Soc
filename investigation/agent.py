"""Build a concise, evidence-based investigation report from logs and a detection."""

from investigation.prompts import NEXT_STEPS, SUMMARY_TEMPLATE
from investigation.schemas import (
    AttackType,
    Detection,
    InvestigationReport,
    LogEvent,
)


def investigate(
    detection: Detection,
    logs: list[LogEvent],
) -> InvestigationReport:
    """Summarize a detection and related log events without external services.

    Logs are considered related when they share the detection's source IP.
    The detection's event ID is retained in the report for correlation.
    """
    _validate_detection(detection)
    related_logs = [log for log in logs if log.get("ip") == detection["ip"]]
    attack_type = detection["attack_type"]

    evidence = [f"Detection reason: {detection['reason']}"]
    evidence.append(f"Confidence score: {detection['score']:.2f}")
    evidence.append(f"Related log events from this IP: {len(related_logs)}")

    attack_logs = [log for log in related_logs if log.get("label") == attack_type]
    if attack_logs:
        evidence.append(f"Logs with matching attack label: {len(attack_logs)}")

    if related_logs:
        first_time = min(log["time"] for log in related_logs)
        last_time = max(log["time"] for log in related_logs)
        evidence.append(f"Related log time range: {first_time} to {last_time}")

    return {
        "event_id": detection["event_id"],
        "attack_type": attack_type,
        "severity": detection["severity"],
        "score": detection["score"],
        "summary": SUMMARY_TEMPLATE.format(
            attack_type=attack_type,
            ip=detection["ip"],
            severity=detection["severity"],
            score=detection["score"],
        ),
        "evidence": evidence,
        "next_steps": list(NEXT_STEPS[attack_type]),
    }


def _validate_detection(detection: Detection) -> None:
    """Check required values at runtime while keeping schemas dependency-free."""
    required = {"event_id", "ip", "attack_type", "severity", "score", "reason"}
    missing = required.difference(detection)
    if missing:
        raise ValueError(f"Detection is missing fields: {', '.join(sorted(missing))}")
    if detection["attack_type"] not in ("sqli", "xss", "brute_force", "traffic_spike"):
        raise ValueError("attack_type must be sqli, xss, brute_force, or traffic_spike")
    if detection["severity"] not in ("low", "medium", "high", "critical"):
        raise ValueError("severity must be low, medium, high, or critical")
    if not isinstance(detection["score"], (int, float)) or not 0 <= detection["score"] <= 1:
        raise ValueError("score must be a number between 0 and 1")
