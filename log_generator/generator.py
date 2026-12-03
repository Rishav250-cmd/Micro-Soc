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
        SQLI_PAYLOADS,
        XSS_PAYLOADS,
    )
except ModuleNotFoundError:  # pragma: no cover - used when run as a script
    from patterns import (
        NORMAL_IPS,
        NORMAL_METHODS,
        NORMAL_METHOD_WEIGHTS,
        NORMAL_URLS,
        PATTERNS,
        SQLI_PAYLOADS,
        XSS_PAYLOADS,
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
ATTACK_STATUSES = [200, 500]
ATTACK_STATUS_WEIGHTS = [0.8, 0.2]
SQLI_IPS = ["203.0.113.40", "203.0.113.41", "203.0.113.42"]
XSS_IPS = ["198.51.100.50", "198.51.100.51", "198.51.100.52"]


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


def generate_sqli_logs(
    n: int,
    start_time: datetime | str,
    seed: int | None = None,
) -> list[LogEvent]:
    """Generate SQL injection events with raw and URL-encoded examples."""
    return _generate_attack_logs(
        n=n,
        start_time=start_time,
        seed=seed,
        attack_type="sqli",
        payloads=SQLI_PAYLOADS,
        attacker_ips=SQLI_IPS,
        endpoint="/search",
    )


def generate_xss_logs(
    n: int,
    start_time: datetime | str,
    seed: int | None = None,
) -> list[LogEvent]:
    """Generate cross-site scripting events with raw and encoded examples."""
    return _generate_attack_logs(
        n=n,
        start_time=start_time,
        seed=seed,
        attack_type="xss",
        payloads=XSS_PAYLOADS,
        attacker_ips=XSS_IPS,
        endpoint="/comments",
    )


def generate_brute_force_logs(
    attacker_ip: str,
    start_time: datetime | str,
    attempts: int = 8,
    success: bool = False,
    seed: int | None = None,
    rule_eligible: bool = True,
) -> list[LogEvent]:
    """Generate failed logins, optionally as a rule or model sequence.

    Rule-eligible sessions send at least five failures inside ten seconds.
    Model-style sessions spread the same failures across a longer window so
    Varish's LSTM sees the behavior without its exact login rule firing.
    """
    if attempts < 5:
        raise ValueError("attempts must be at least 5 to exercise the brute-force rule")
    request_count = attempts + int(success)
    if request_count > 21:
        raise ValueError("attempts and optional success must fit within a 60-second window")

    current_time = _parse_start_time(start_time)
    rng = random.Random(seed)
    events: list[LogEvent] = []
    elapsed = 0
    total_gaps = request_count - 1

    for index in range(request_count):
        if index:
            remaining_gaps = total_gaps - index
            min_gap, preferred_max = (1, 2) if rule_eligible else (3, 5)
            max_gap = min(preferred_max, 60 - elapsed - min_gap * remaining_gaps)
            gap = rng.randint(min_gap, max_gap)
            current_time += timedelta(seconds=gap)
            elapsed += gap

        is_success = success and index == request_count - 1
        events.append(
            {
                "time": current_time.isoformat(timespec="seconds"),
                "ip": attacker_ip,
                "method": "POST",
                "url": "/login" if rule_eligible else "/session",
                "status": 200 if is_success else 401,
                "payload": "user=alice&password=example",
                "label": "brute_force",
            }
        )

    return events


def generate_traffic_spike_logs(
    attacker_ip: str,
    start_time: datetime | str,
    count: int = 80,
    seed: int | None = None,
    rule_eligible: bool = True,
) -> list[LogEvent]:
    """Generate same-IP traffic bursts, rule-triggering or LSTM-oriented."""
    if rule_eligible and count < 51:
        raise ValueError("count must be at least 51 to exercise the traffic-spike rule")
    if not rule_eligible and count < 6:
        raise ValueError("count must be at least 6 for an LSTM traffic sequence")

    start = _parse_start_time(start_time)
    rng = random.Random(seed)
    urls = ["/", "/products", "/api/items", "/api/search", "/status", "/catalog"]
    span_seconds = 7.9 if rule_eligible else 4.9
    gap_seconds = span_seconds / (count - 1)
    events: list[LogEvent] = []

    for index in range(count):
        request_time = start + timedelta(seconds=index * gap_seconds)
        events.append(
            {
                "time": request_time.isoformat(timespec="milliseconds"),
                "ip": attacker_ip,
                "method": "GET",
                "url": rng.choice(urls),
                "status": 200,
                "payload": "",
                "label": "traffic_spike",
            }
        )

    return events


def _parse_start_time(start_time: datetime | str) -> datetime:
    """Accept either a datetime or an ISO timestamp string."""
    if isinstance(start_time, str):
        return datetime.fromisoformat(start_time.replace("Z", "+00:00"))
    return start_time


def _generate_attack_logs(
    n: int,
    start_time: datetime | str,
    seed: int | None,
    attack_type: str,
    payloads: list[str],
    attacker_ips: list[str],
    endpoint: str,
) -> list[LogEvent]:
    """Build seeded attack events, alternating URL and body placement."""
    from urllib.parse import quote

    if n < 0:
        raise ValueError("n must be zero or greater")
    if isinstance(start_time, str):
        current_time = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
    else:
        current_time = start_time

    rng = random.Random(seed)
    events: list[LogEvent] = []

    for index in range(n):
        if index:
            current_time += timedelta(seconds=rng.randint(1, 30))
        raw_payload = rng.choice(payloads)
        # Alternate placement and include encoded samples predictably, even
        # when a short demo set is generated.
        encoded = index % 3 == 1
        value = quote(raw_payload, safe="") if encoded else raw_payload
        in_url = index % 2 == 0
        events.append(
            {
                "time": current_time.isoformat(timespec="seconds"),
                "ip": rng.choice(attacker_ips),
                "method": "GET" if in_url else "POST",
                "url": f"{endpoint}?q={value}" if in_url else endpoint,
                "status": rng.choices(ATTACK_STATUSES, weights=ATTACK_STATUS_WEIGHTS, k=1)[0],
                "payload": "" if in_url else value,
                "label": attack_type,
            }
        )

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

    example_time = datetime(2026, 11, 29, 10, 0, 0)
    print("SQL injection logs:")
    pprint(generate_sqli_logs(5, example_time, seed=7))
    print("XSS logs:")
    pprint(generate_xss_logs(5, example_time, seed=7))
