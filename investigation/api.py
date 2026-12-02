"""Small plain-dictionary interface for callers such as Vaibhav's dashboard."""

from typing import Any

from investigation.agent import investigate
from investigation.schemas import InvestigationOut, Severity


SEVERITIES: tuple[Severity, ...] = ("low", "medium", "high", "critical")


def get_investigation(
    detection_dict: dict[str, Any],
    related_logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return an InvestigationOut as a dict; convert all failures to safe output."""
    try:
        detection_data = dict(detection_dict)
        if detection_data.get("event_id") is not None:
            detection_data["event_id"] = str(detection_data["event_id"])
        report = investigate(detection_data, related_logs)
        return report.model_dump()
    except Exception:
        severity = "medium"
        event_id = "unknown"
        if isinstance(detection_dict, dict):
            candidate_severity = detection_dict.get("severity")
            if candidate_severity in SEVERITIES:
                severity = candidate_severity
            candidate_event_id = detection_dict.get("event_id")
            if candidate_event_id is not None:
                try:
                    event_id = str(candidate_event_id)
                except Exception:
                    event_id = "unknown"

        safe_result = InvestigationOut(
            event_id=event_id,
            risk_level=severity,
            confidence=0.0,
            explanation="Investigation unavailable because the input or analysis failed.",
            evidence=[],
            recommended_focus="Review the detection and related logs.",
            source="error",
        )
        return safe_result.model_dump()
