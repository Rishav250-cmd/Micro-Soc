"""Generate labeled sample web logs for MicroSOC demos and local development."""

import random
from datetime import datetime, timedelta
from typing import TypedDict

try:  # Support both ``python -m log_generator.generator`` and direct execution.
    from log_generator.patterns import (
        NORMAL_IPS,
        NORMAL_METHODS,
        NORMAL_METHOD_WEIGHTS,
        NORMAL_URLS,
        PATTERNS,
    )
except ModuleNotFoundError:  # pragma: no cover - used when run as a script
    from patterns import (
        NORMAL_IPS,
        NORMAL_METHODS,
        NORMAL_METHOD_WEIGHTS,
        NORMAL_URLS,
        PATTERNS,
    )


class LogEvent(TypedDict):
    time: str
    ip: str
    method: str
    url: str
    status: int
    payload: str
    label: str


LABELS = ("normal", "sqli", "xss", "brute_force", "traffic_spike")
NORMAL_STATUSES = [200, 301, 304, 404]
NORMAL_STATUS_WEIGHTS = [0.82, 0.08, 0.07, 0.03]


def generate_normal_logs(
    n: int,
    start_time: datetime | str,
    seed: int | None = None,
) -> list[LogEvent]:
    """Generate ``n`` normal events with increasing, slightly irregular times."""
    if n < 0:
        raise ValueError("n must be zero or greater")

    if isinstance(start_time, str):
        current_time = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
    else:
        current_time = start_time

    rng = random.Random(seed)
    events: list[LogEvent] = []
    sent_login_401 = False

    for index in range(n):
        if index:
            current_time += timedelta(seconds=rng.randint(1, 30))

        method = rng.choices(NORMAL_METHODS, weights=NORMAL_METHOD_WEIGHTS, k=1)[0]
        url = "/login" if method == "POST" else rng.choice(NORMAL_URLS)
        status = rng.choices(NORMAL_STATUSES, weights=NORMAL_STATUS_WEIGHTS, k=1)[0]

        # A single failed login can represent a normal user's typo.
        if url == "/login" and not sent_login_401 and rng.random() < 0.08:
            status = 401
            sent_login_401 = True

        payload = f"user={rng.choice(['alice', 'sam', 'jordan'])}" if method == "POST" else ""
        events.append(
            {
                "time": current_time.isoformat(timespec="seconds"),
                "ip": rng.choice(NORMAL_IPS),
                "method": method,
                "url": url,
                "status": status,
                "payload": payload,
                "label": "normal",
            }
        )

    # Keep larger sample sets useful for demos even when the random draws
    # happen to select GET for every event.
    if n >= 10 and not any(event["method"] == "POST" for event in events):
        event = events[rng.randrange(n)]
        event["method"] = "POST"
        event["url"] = "/login"
        event["payload"] = "user=alice"

    return events


def generate_logs(
    count: int = 100,
    start_time: datetime | None = None,
    seed: int | None = None,
    attack_ratio: float = 0.2,
) -> list[LogEvent]:
    """Return ``count`` events, with timestamps one second apart.

    ``attack_ratio`` controls how often an attack label is chosen. The seed
    makes the output repeatable, which is useful for demos and debugging.
    """
    if count < 0:
        raise ValueError("count must be zero or greater")
    if not 0.0 <= attack_ratio <= 1.0:
        raise ValueError("attack_ratio must be between 0 and 1")

    rng = random.Random(seed)
    current_time = start_time or datetime.now().replace(microsecond=0)
    events: list[LogEvent] = []
    attack_labels = LABELS[1:]

    for index in range(count):
        if attack_ratio == 0:
            label = "normal"
        elif attack_ratio == 1:
            label = rng.choice(attack_labels)
        else:
            label = rng.choice(attack_labels) if rng.random() < attack_ratio else "normal"

        if label == "normal":
            # Reuse the caller's RNG so the combined generator stays repeatable.
            normal_event = generate_normal_logs(
                1,
                current_time + timedelta(seconds=index),
                seed=rng.randrange(2**32),
            )[0]
            events.append(normal_event)
        else:
            event = dict(rng.choice(PATTERNS[label]))
            event["time"] = (current_time + timedelta(seconds=index)).isoformat(timespec="seconds")
            events.append(event)  # type: ignore[arg-type]

    return events


if __name__ == "__main__":
    from pprint import pprint

    pprint(generate_normal_logs(10, datetime(2026, 11, 29, 10, 0, 0), seed=7))
