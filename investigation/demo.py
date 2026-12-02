"""Run one fake investigation for each supported attack type."""

import json
from datetime import datetime, timedelta

from investigation.api import get_investigation


START = datetime(2026, 12, 2, 10, 0, 0)


def _log(
    event_id: str,
    ip: str,
    seconds: int,
    url: str,
    status: int,
    payload: str,
    label: str,
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "time": (START + timedelta(seconds=seconds)).isoformat(),
        "ip": ip,
        "method": "POST" if "login" in url else "GET",
        "url": url,
        "status": status,
        "payload": payload,
        "label": label,
    }


def _detection(event_id: str, ip: str, attack_type: str, reason: str) -> dict[str, object]:
    return {
        "event_id": event_id,
        "ip": ip,
        "attack_type": attack_type,
        "severity": "high",
        "score": 0.94,
        "reason": reason,
    }


def main() -> None:
    """Print clear JSON results for SQLi, XSS, brute force, and traffic spike."""
    cases = [
        (
            _detection("demo_sqli", "198.51.100.10", "sqli", "SQLi marker detected."),
            [
                _log("1", "198.51.100.10", 0, "/search?q=UNION%20SELECT", 403, "UNION SELECT", "sqli"),
                _log("2", "198.51.100.10", 10, "/items?id=DROP%20TABLE", 500, "DROP TABLE", "sqli"),
            ],
        ),
        (
            _detection("demo_xss", "198.51.100.11", "xss", "XSS marker detected."),
            [
                _log("3", "198.51.100.11", 0, "/comments", 400, "<script>alert(1)</script>", "xss"),
                _log("4", "198.51.100.11", 10, "/profile?q=javascript:alert(1)", 403, "", "xss"),
            ],
        ),
        (
            _detection("demo_brute_force", "198.51.100.12", "brute_force", "Repeated failed logins."),
            [
                _log(f"{5 + index}", "198.51.100.12", index * 5, "/login", 401, "user=admin", "normal")
                for index in range(3)
            ],
        ),
        (
            _detection("demo_traffic_spike", "198.51.100.13", "traffic_spike", "High request count."),
            [
                _log(
                    f"{8 + index}",
                    "198.51.100.13",
                    index,
                    ["/", "/products", "/api/items"][index % 3],
                    200,
                    "",
                    "normal",
                )
                for index in range(5)
            ],
        ),
    ]

    for detection, related_logs in cases:
        print(f"=== {detection['attack_type']} ===")
        print(json.dumps(get_investigation(detection, related_logs), indent=2))


if __name__ == "__main__":
    main()
