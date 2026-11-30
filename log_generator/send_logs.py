"""Send a generated logs.json dataset to the MicroSOC backend in batches."""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:  # Give a useful hint if the optional client is not installed.
    requests = None  # type: ignore[assignment]


DEFAULT_URL = "http://localhost:8000/logs"
BATCH_SIZE = 100


def find_logs_file() -> Path:
    """Use logs.json in the current directory, or fall back to the project root."""
    local_file = Path.cwd() / "logs.json"
    if local_file.is_file():
        return local_file
    return Path(__file__).resolve().parent.parent / "logs.json"


def send_logs(url: str, delay: float = 0.0, logs_path: str | Path | None = None) -> int:
    """POST the dataset in batches and return the number accepted by the API."""
    if requests is None:
        print("The requests package is required. Install it with: python -m pip install requests", file=sys.stderr)
        return 1
    if delay < 0:
        print("--delay must be zero or greater.", file=sys.stderr)
        return 1

    source = Path(logs_path) if logs_path is not None else find_logs_file()
    try:
        with source.open(encoding="utf-8") as input_file:
            logs: Any = json.load(input_file)
    except (OSError, json.JSONDecodeError) as error:
        print(f"Could not read {source}: {error}", file=sys.stderr)
        return 1

    if not isinstance(logs, list) or any(not isinstance(event, dict) for event in logs):
        print(f"{source} must contain a JSON list of log objects.", file=sys.stderr)
        return 1

    accepted = 0
    for offset in range(0, len(logs), BATCH_SIZE):
        batch = logs[offset : offset + BATCH_SIZE]
        try:
            response = requests.post(url, json=batch, timeout=30)
            response.raise_for_status()
            result = response.json()
        except requests.exceptions.ConnectionError:
            print(f"Could not connect to {url}. Is Rishav's backend running?", file=sys.stderr)
            print(f"Accepted before the connection failed: {accepted}", file=sys.stderr)
            return 1
        except requests.exceptions.RequestException as error:
            print(f"Request to {url} failed: {error}", file=sys.stderr)
            print(f"Accepted before the request failed: {accepted}", file=sys.stderr)
            return 1
        except ValueError as error:
            print(f"The backend returned an invalid JSON response: {error}", file=sys.stderr)
            return 1

        ids = result.get("ids") if isinstance(result, dict) else None
        if not isinstance(ids, list):
            print("The backend response did not contain an 'ids' list.", file=sys.stderr)
            return 1
        accepted += len(ids)

        if delay and offset + BATCH_SIZE < len(logs):
            time.sleep(delay)

    print(f"Accepted {accepted} of {len(logs)} logs.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Send logs.json to the MicroSOC API.")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"logs endpoint (default: {DEFAULT_URL})")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds to wait between batches")
    args = parser.parse_args()
    return send_logs(url=args.url, delay=args.delay)


if __name__ == "__main__":
    raise SystemExit(main())
