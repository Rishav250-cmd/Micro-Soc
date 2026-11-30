"""Generate labeled sample web logs for MicroSOC demos and local development."""

import random
from datetime import datetime, timedelta
from typing import TypedDict

from log_generator.patterns import PATTERNS


class LogEvent(TypedDict):
    time: str
    ip: str
    method: str
    url: str
    status: int
    payload: str
    label: str


LABELS = ("normal", "sqli", "xss", "brute_force", "traffic_spike")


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

        event = dict(rng.choice(PATTERNS[label]))
        event["time"] = (current_time + timedelta(seconds=index)).isoformat(timespec="seconds")
        events.append(event)  # type: ignore[arg-type]

    return events
