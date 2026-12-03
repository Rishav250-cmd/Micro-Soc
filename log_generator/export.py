"""Build and export repeatable MicroSOC demo datasets."""

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

try:  # Support package imports and ``python log_generator/export.py``.
    from log_generator.generator import (
        LogEvent,
        generate_brute_force_logs,
        generate_normal_logs,
        generate_sqli_logs,
        generate_traffic_spike_logs,
        generate_xss_logs,
    )
except ModuleNotFoundError:  # pragma: no cover - used when run as a script
    from generator import (
        LogEvent,
        generate_brute_force_logs,
        generate_normal_logs,
        generate_sqli_logs,
        generate_traffic_spike_logs,
        generate_xss_logs,
    )


FIELDS = ("time", "ip", "method", "url", "status", "payload", "label")
LABELS = ("normal", "sqli", "xss", "brute_force", "traffic_spike")
DEFAULT_START_TIME = datetime(2026, 11, 29, 10, 0, 0)


def export_json(events: Iterable[LogEvent], path: str | Path) -> None:
    """Write events as a formatted JSON array."""
    with Path(path).open("w", encoding="utf-8") as output:
        json.dump(list(events), output, indent=2)
        output.write("\n")


def export_csv(events: Iterable[LogEvent], path: str | Path) -> None:
    """Write events as CSV, preserving the shared field names and order."""
    with Path(path).open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(events)


def build_dataset(
    seed: int = 42,
    output_dir: str | Path = ".",
    start_time: datetime = DEFAULT_START_TIME,
) -> list[LogEvent]:
    """Generate the full mixed dataset, write its files, and print label totals."""
    rng = random.Random(seed)
    # Keep a healthy normal baseline while making each attack class visible
    # in the dashboard's incident-only table during a demo.
    normal_logs = generate_normal_logs(1200, start_time, seed=rng.randrange(2**32))
    timeline_start = datetime.fromisoformat(normal_logs[0]["time"])
    timeline_end = datetime.fromisoformat(normal_logs[-1]["time"])
    timeline_seconds = (timeline_end - timeline_start).total_seconds()

    attack_logs: list[LogEvent] = []

    # Spread the individual request attacks from the start to the end of the
    # normal traffic timeline instead of appending one large attack block.
    sqli_logs = generate_sqli_logs(150, timeline_start, seed=rng.randrange(2**32))
    xss_logs = generate_xss_logs(150, timeline_start, seed=rng.randrange(2**32))
    _spread_across_timeline(sqli_logs, timeline_start, timeline_seconds)
    _spread_across_timeline(xss_logs, timeline_start, timeline_seconds)
    attack_logs.extend(sqli_logs)
    attack_logs.extend(xss_logs)

    # Each behavior-based attack remains a coherent session or burst, while
    # session starts are distributed across the overall time range.
    for index in range(8):
        session_start = _timeline_position(timeline_start, timeline_seconds, index + 1, 9)
        attack_logs.extend(
            generate_brute_force_logs(
                attacker_ip=f"198.51.100.{100 + index}",
                start_time=session_start,
                attempts=8,
                seed=rng.randrange(2**32),
                rule_eligible=index % 2 == 0,
            )
        )

    for index in range(8):
        burst_start = _timeline_position(timeline_start, timeline_seconds, index + 1, 9)
        rule_eligible = index % 2 == 0
        attack_logs.extend(
            generate_traffic_spike_logs(
                attacker_ip=f"203.0.113.{100 + index}",
                start_time=burst_start,
                count=80 if rule_eligible else 12,
                seed=rng.randrange(2**32),
                rule_eligible=rule_eligible,
            )
        )

    events = sorted(normal_logs + attack_logs, key=lambda event: event["time"])
    sample = _make_sample(events)

    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    export_json(events, target_dir / "logs.json")
    export_csv(events, target_dir / "logs.csv")
    export_json(sample, target_dir / "sample_logs.json")

    counts = Counter(event["label"] for event in events)
    print(f"Total logs: {len(events)}")
    for label in LABELS:
        print(f"{label}: {counts[label]}")

    return events


def _spread_across_timeline(
    events: list[LogEvent],
    timeline_start: datetime,
    timeline_seconds: float,
) -> None:
    """Assign attack events evenly spaced timestamps over the normal timeline."""
    denominator = max(len(events) - 1, 1)
    for index, event in enumerate(events):
        offset = timeline_seconds * index / denominator
        event["time"] = (timeline_start + timedelta(seconds=offset)).isoformat(timespec="seconds")


def _timeline_position(
    timeline_start: datetime,
    timeline_seconds: float,
    numerator: int,
    denominator: int,
) -> datetime:
    """Return a point inside the timeline at the requested fraction."""
    return timeline_start + timedelta(seconds=timeline_seconds * numerator / denominator)


def _make_sample(events: list[LogEvent]) -> list[LogEvent]:
    """Pick 20 representative events while including every label."""
    per_label: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        per_label[event["label"]].append(event)

    sample: list[LogEvent] = []
    for label in LABELS:
        take = 12 if label == "normal" else 2
        sample.extend(per_label[label][:take])
    return sorted(sample, key=lambda event: event["time"])


def main() -> None:
    """Read command-line options and create the dataset files."""
    parser = argparse.ArgumentParser(description="Generate the MicroSOC demo dataset.")
    parser.add_argument("--seed", type=int, default=42, help="seed for repeatable output")
    parser.add_argument(
        "--output-dir",
        default=".",
        help="folder for logs.json, logs.csv, and sample_logs.json (default: current folder)",
    )
    args = parser.parse_args()
    build_dataset(seed=args.seed, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
