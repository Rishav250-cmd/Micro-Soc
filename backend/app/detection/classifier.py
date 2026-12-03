"""Client for Varish's rule-first, LSTM-fallback prediction API."""

import logging
from typing import Any

import httpx
from fastapi.encoders import jsonable_encoder

from app.config import ML_ENABLED, ML_MODE, ML_THRESHOLD, ML_TIMEOUT, ML_URL

logger = logging.getLogger(__name__)


def _unavailable() -> dict[str, Any]:
    return {"available": False}


def _reason_text(reason: Any) -> str:
    if isinstance(reason, list):
        return "; ".join(str(part) for part in reason)
    return "" if reason is None else str(reason)


def get_ml_result(log_or_window: Any) -> dict[str, Any]:
    """Return Varish's rule/LSTM result or ``available=False`` on failure."""
    if not ML_ENABLED:
        return _unavailable()

    try:
        payload = jsonable_encoder(log_or_window)
        if ML_MODE == "stateless":
            logs = payload if isinstance(payload, list) else [payload]
            if not logs:
                raise ValueError("ML log window cannot be empty")
            response = httpx.post(
                f"{ML_URL}/predict_stateless",
                json={"logs": logs},
                timeout=ML_TIMEOUT,
            )
        else:
            # The stateful endpoint stores history per IP and applies Varish's
            # own rules before falling back to the LSTM.
            current_log = payload[-1] if isinstance(payload, list) and payload else payload
            if not current_log:
                raise ValueError("ML log cannot be empty")
            response = httpx.post(
                f"{ML_URL}/predict",
                params={"use_rules": "true"},
                json=current_log,
                timeout=ML_TIMEOUT,
            )

        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("ML response must be a JSON object")

        source = result.get("source") or result.get("souce")
        if not isinstance(source, str) or source.lower() not in {"rule", "lstm"}:
            logger.warning("Ignoring ML result with unknown source: %r", source)
            return _unavailable()
        source = source.lower()

        label = result.get("attack_type", result.get("label"))
        if not isinstance(label, str):
            raise ValueError("ML response is missing an attack label")
        # Accept the ML service's current legacy API label, but persist only `sqli`.
        if label == "sql_injection":
            label = "sqli"

        probabilities = result.get("probabilities") or {}
        # Varish's `score` is the anomaly score (1 - P(normal)) for LSTM
        # results. It is comparable across labels; `confidence` is only the
        # probability of the winning class and can misleadingly look like a
        # calibrated certainty. Keep fallbacks for older service responses.
        score = result.get("score")
        if score is None:
            confidence = result.get("confidence")
            if label == "normal":
                normal_confidence = confidence
                if normal_confidence is None:
                    normal_confidence = probabilities.get("normal")
                if normal_confidence is None:
                    raise ValueError("ML response is missing normal confidence")
                score = 1.0 - float(normal_confidence)
            else:
                service_label = "sql_injection" if label == "sqli" else label
                score = probabilities.get(label, probabilities.get(service_label, confidence))
                if score is None:
                    raise ValueError("ML response is missing attack probability")
        score = float(score)

        if not 0.0 <= score <= 1.0:
            raise ValueError("ML score must be between 0 and 1")
        score = round(score, 4)

        return {
            "available": True,
            "ml_label": label,
            "ml_score": score,
            "reason": _reason_text(result.get("reason")),
            "source": source,
        }
    except Exception as exc:
        logger.warning("ML prediction unavailable: %s", exc)
        return _unavailable()


def select_detection(rule_detections: list[dict], ml_result: dict) -> dict[str, Any] | None:
    """Select one source per event: Varish's rule, LSTM, or local fallback rule."""
    ml_score = ml_result.get("ml_score") if ml_result.get("available") else None
    ml_label = ml_result.get("ml_label") if ml_result.get("available") else None
    if not isinstance(ml_score, (int, float)) or not 0.0 <= ml_score <= 1.0:
        ml_score = None

    if ml_result.get("available"):
        source = ml_result.get("source")
        if source == "rule" and ml_label not in (None, "normal"):
            return {
                "attack_type": ml_label,
                "severity": ml_result.get("severity") or "high",
                "score": float(ml_score or 0.0),
                "reason": str(ml_result.get("reason") or "Varish ML rule matched."),
                "ml_score": None,
                "ml_label": None,
                "source": "rule",
            }
        if (
            source == "lstm"
            and ml_score is not None
            and ml_score >= ML_THRESHOLD
            and ml_label not in (None, "normal")
        ):
            severity = ml_result.get("severity") or (
                "high" if ml_label in {"sqli", "xss"} else "medium"
            )
            return {
                "attack_type": ml_label,
                "severity": severity,
                "score": float(ml_score),
                "reason": f"LSTM flagged {ml_label}: {ml_result.get('reason') or 'an anomaly'}",
                "ml_score": float(ml_score),
                "ml_label": ml_label,
                "source": "ml",
            }
        return None

    if not rule_detections:
        return None
    severity_levels = ["low", "medium", "high", "critical"]
    rule = max(
        rule_detections,
        key=lambda item: (
            severity_levels.index(item["severity"])
            if item.get("severity") in severity_levels
            else -1,
            item.get("score", 0.0),
        ),
    )
    rule_reason = rule.get("reason", "Rule matched")
    return {
        **rule,
        "reason": f"Backend fallback rule: {rule_reason}",
        "ml_score": None,
        "ml_label": None,
        "source": "rule",
    }
