"""Small process-wide circuit breaker for exhausted Gemini quota."""

from threading import Lock

_quota_exhausted = False
_lock = Lock()


def quota_is_exhausted() -> bool:
    with _lock:
        return _quota_exhausted


def note_llm_failure(error: Exception) -> bool:
    """Stop repeating calls after a provider quota response; return breaker state."""
    global _quota_exhausted
    message = str(error).upper()
    if "RESOURCE_EXHAUSTED" in message or "429" in message and "QUOTA" in message:
        with _lock:
            _quota_exhausted = True
    return quota_is_exhausted()
