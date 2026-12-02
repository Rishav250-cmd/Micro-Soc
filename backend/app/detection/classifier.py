"""Client for Varish's LSTM prediction API."""

import logging
from typing import Any

import httpx
from fastapi.encoders import jsonable_encoder

from app.config import ML_ENABLED, ML_TIMEOUT, ML_URL

logger = logging.getLogger(__name__)


def _unavailable() -> dict[str, Any]:
    return {"available": False}


def _reason_text(reason: Any) -> str:
    if isinstance(reason, list):
        return "; ".join(str(part) for part in reason)
    return "" if reason is None else str(reason)


def get_ml_result(log_or_window: Any) -> dict[str, Any]:
    """Return an LSTM result, or ``available=False`` if ML cannot provide one."""
    if not ML_ENABLED:
        return _unavailable()

    try:
        payload = jsonable_encoder(log_or_window)
        if isinstance(payload, list):
            if not payload:
                raise ValueError("ML log window cannot be empty")
            response = httpx.post(
                f"{ML_URL}/predict_stateless",
                json={"logs": payload},
                timeout=ML_TIMEOUT,
            )
        else:
            response = httpx.post(
                f"{ML_URL}/predict",
                params={"use_rules": "false"},
                json=payload,
                timeout=ML_TIMEOUT,
            )

        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("ML response must be a JSON object")

        # Only accept LSTM output; the ML service's own rule results are ignored.
        source = result.get("source") or result.get("souce")
        if not isinstance(source, str) or source.lower() != "lstm":
            logger.warning("Ignoring ML result with non-LSTM source: %r", source)
            return _unavailable()

        label = result.get("attack_type", result.get("label"))
        if not isinstance(label, str):
            raise ValueError("ML response is missing an attack label")
        # Accept the ML service's current legacy API label, but persist only `sqli`.
        if label == "sql_injection":
            label = "sqli"

        probabilities = result.get("probabilities") or {}
        confidence = result.get("confidence")
        if label == "normal":
            normal_confidence = confidence
            if normal_confidence is None:
                normal_confidence = probabilities.get("normal")
            if normal_confidence is None:
                raise ValueError("ML response is missing normal confidence")
            score = 1.0 - float(normal_confidence)
        else:
            # Read the class probability, with confidence as the service fallback.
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
