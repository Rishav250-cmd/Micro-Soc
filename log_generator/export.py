"""Export generated MicroSOC events using only the Python standard library."""

import csv
import json
from pathlib import Path
from typing import Iterable

from log_generator.generator import LogEvent


FIELDS = ("time", "ip", "method", "url", "status", "payload", "label")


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
