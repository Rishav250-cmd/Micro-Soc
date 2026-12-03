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
        if source == "rule":
            # Keep Varish's rule as the detection while storing the optional
            # LSTM shadow output separately for transparency.
            shadow_score = result.get("lstm_score") if result.get("lstm_checked") is True else None
            shadow_label = result.get("lstm_label") if shadow_score is not None else None
            if shadow_label == "sql_injection":
                shadow_label = "sqli"
            if shadow_score is not None:
                shadow_score = float(shadow_score)
                if not 0.0 <= shadow_score <= 1.0:
                    raise ValueError("LSTM shadow score must be between 0 and 1")
                shadow_score = round(shadow_score, 4)
            return {
                "available": True,
                "lstm_checked": result.get("lstm_checked") is True and shadow_score is not None,
                "ml_label": shadow_label,
                "ml_score": shadow_score,
                "rule_label": label,
                "rule_score": round(float(result.get("score", result.get("confidence", 0.0))), 4),
                "severity": result.get("severity"),
                "reason": _reason_text(result.get("reason")),
                "source": source,
            }

        # `score` is the service's anomaly score (1 - P(normal)); it is not
        # the winning-class probability or a calibrated confidence value.
        score = result.get("score")
        if score is None:
            normal_probability = probabilities.get("normal")
            if normal_probability is not None:
                score = 1.0 - float(normal_probability)
            elif label == "normal":
                score = 1.0 - float(result.get("confidence", 1.0))
            else:
                service_label = "sql_injection" if label == "sqli" else label
                score = probabilities.get(label, probabilities.get(service_label, result.get("confidence")))
        if score is None:
            raise ValueError("ML response is missing an anomaly score")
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
        if source == "rule":
            rule_label = ml_result.get("rule_label") or ml_label
            if rule_label in (None, "normal"):
                return None
            shadow_scored = ml_result.get("lstm_checked") is True
            return {
                "attack_type": rule_label,
                "severity": ml_result.get("severity") or "high",
                "score": float(ml_result.get("rule_score") or 0.0),
                "reason": str(ml_result.get("reason") or "Varish ML rule matched."),
                "ml_score": float(ml_score) if shadow_scored and ml_score is not None else None,
                "ml_label": ml_label if shadow_scored else None,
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
