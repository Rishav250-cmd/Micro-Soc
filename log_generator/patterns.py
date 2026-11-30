"""Small, readable templates for normal and suspicious web log events."""

from typing import TypedDict


class LogPattern(TypedDict):
    """The variable parts of a generated log event."""

    ip: str
    method: str
    url: str
    status: int
    payload: str
    label: str


PATTERNS: dict[str, list[LogPattern]] = {
    "normal": [
        {
            "ip": "192.168.1.10",
            "method": "GET",
            "url": "/",
            "status": 200,
            "payload": "",
            "label": "normal",
        },
        {
            "ip": "192.168.1.11",
            "method": "GET",
            "url": "/products",
            "status": 200,
            "payload": "",
            "label": "normal",
        },
        {
            "ip": "192.168.1.12",
            "method": "POST",
            "url": "/login",
            "status": 200,
            "payload": "username=alex",
            "label": "normal",
        },
    ],
    "sqli": [
        {
            "ip": "203.0.113.20",
            "method": "GET",
            "url": "/search?q=%27%20OR%201%3D1--",
            "status": 400,
            "payload": "' OR 1=1 --",
            "label": "sqli",
        },
        {
            "ip": "203.0.113.20",
            "method": "GET",
            "url": "/items?id=1%20UNION%20SELECT%20password",
            "status": 403,
            "payload": "UNION SELECT password",
            "label": "sqli",
        },
    ],
    "xss": [
        {
            "ip": "203.0.113.21",
            "method": "POST",
            "url": "/comments",
            "status": 400,
            "payload": "<script>alert('x')</script>",
            "label": "xss",
        },
        {
            "ip": "203.0.113.21",
            "method": "GET",
            "url": "/profile?name=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
            "status": 403,
            "payload": "<img src=x onerror=alert(1)>",
            "label": "xss",
        },
    ],
    "brute_force": [
        {
            "ip": "203.0.113.22",
            "method": "POST",
            "url": "/login",
            "status": 401,
            "payload": "username=admin&password=guess",
            "label": "brute_force",
        },
        {
            "ip": "203.0.113.22",
            "method": "POST",
            "url": "/login",
            "status": 403,
            "payload": "username=root&password=guess",
            "label": "brute_force",
        },
    ],
    "traffic_spike": [
        {
            "ip": "203.0.113.23",
            "method": "GET",
            "url": "/api/search",
            "status": 429,
            "payload": "q=load-test",
            "label": "traffic_spike",
        },
        {
            "ip": "203.0.113.23",
            "method": "GET",
            "url": "/api/status",
            "status": 503,
            "payload": "",
            "label": "traffic_spike",
        },
    ],
}

