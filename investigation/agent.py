"""Rule-based and Gemini-assisted MicroSOC investigation summaries."""

import json
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from investigation.evidence import build_evidence, format_evidence_lines
from investigation.prompts import SYSTEM_PROMPT
from investigation.schemas import AttackType, DetectionIn, InvestigationOut, Severity

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover - environment may provide variables directly
    pass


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
_gemini_quota_exhausted = False


def investigate(
    detection: DetectionIn | dict[str, Any],
    related_logs: list[dict[str, Any]] | None = None,
) -> InvestigationOut:
    """Use Gemini when enabled, validating its claims against computed evidence."""
    global _gemini_quota_exhausted
    if not isinstance(detection, DetectionIn):
        detection = DetectionIn.model_validate(detection)

    logs = related_logs or []
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not _use_llm(api_key) or not api_key or _gemini_quota_exhausted:
        return _investigate_rules(detection, logs)

    evidence = build_evidence(detection, logs)
    evidence_lines = format_evidence_lines(evidence)
    user_prompt = json.dumps(
        {
            "detection": detection.model_dump(),
            "evidence_lines": evidence_lines,
        },
        ensure_ascii=False,
        indent=2,
    )

    for attempt in range(2):
        try:
            reply = call_llm(SYSTEM_PROMPT, user_prompt)
        except Exception as exc:
            # Network, SDK, and API errors use the established deterministic summary.
            message = str(exc).upper()
            if "RESOURCE_EXHAUSTED" in message or ("429" in message and "QUOTA" in message):
                _gemini_quota_exhausted = True
            return _investigate_rules(detection, logs)

        try:
            report = InvestigationOut.model_validate_json(_strip_json_fence(reply))
            if not all(item in evidence_lines for item in report.evidence):
                raise ValueError("LLM returned evidence that was not supplied in the prompt")
            return report.model_copy(update={"source": "llm"})
        except (ValueError, TypeError):
            if attempt == 1:
                return _investigate_rules(detection, logs)

    return _investigate_rules(detection, logs)


def _use_llm(api_key: str) -> bool:
    """Read USE_LLM, defaulting to enabled only when a key is configured."""
    value = os.getenv("USE_LLM")
    if value is None or not value.strip():
        return bool(api_key)
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _strip_json_fence(reply: str) -> str:
    """Allow a JSON code fence while still validating the JSON itself."""
    if not isinstance(reply, str):
        raise ValueError("LLM reply must be text")
    text = reply.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def _investigate_rules(
    detection: DetectionIn,
    related_logs: list[dict[str, Any]],
) -> InvestigationOut:
    """Create the original Day 1 rule-based report."""
    logs = related_logs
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
        source="rules",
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
    system_prompt: str,
    user_prompt: str,
) -> str:
    """Ask Google Gemini for JSON using the configured API key and model."""
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GOOGLE_API_KEY is not configured")
    model_name = os.getenv("LLM_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )
    except ImportError:
        try:
            import google.generativeai as genai
        except ImportError as error:
            raise RuntimeError(
                "Install google-genai or google-generativeai to use Gemini"
            ) from error

        genai.configure(api_key=api_key)
        model = genai.GenerativeModel(
            model_name=model_name,
            system_instruction=system_prompt,
            generation_config={"temperature": 0.2, "response_mime_type": "application/json"},
        )
        response = model.generate_content(user_prompt)

    text = getattr(response, "text", None)
    if not isinstance(text, str) or not text.strip():
        raise RuntimeError("Gemini returned an empty response")
    return text
