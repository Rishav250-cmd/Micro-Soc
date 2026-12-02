# Investigation agent

The Investigation agent turns a detection and its related network logs into a
short risk summary. Its facts come from log data. It can use Gemini when enabled
and falls back to the Day 1 rule-based summary if Gemini is unavailable.

## Run the demo

From the project root, install the Investigation dependencies and run the demo:

```bash
python3 -m pip install pydantic python-dotenv google-genai
python3 -m investigation.demo
```

The demo prints one JSON result for each supported attack type: `sqli`, `xss`,
`brute_force`, and `traffic_spike`.

## Environment settings

Copy the root `.env.example` to `.env` and add your Google API key to enable
Gemini. `.env` is ignored by Git.

| Setting | Purpose | Default |
| --- | --- | --- |
| `GOOGLE_API_KEY` | Gemini API credential | Not set; uses rules without a key |
| `USE_LLM` | Enable or disable Gemini (`true`/`false`) | `true` when a key exists, otherwise `false` |
| `LLM_MODEL` | Gemini model name | `gemini-3.8-flash` |

Set `USE_LLM=false` to run the demo using only the rule-based investigator. If
Gemini is enabled but a request fails or returns invalid data, the investigator
uses the rule-based result.

## Python interface

```python
get_investigation(detection_dict, related_logs=None) -> dict
```

`detection_dict` is a plain dictionary with the Detection fields: `event_id`,
`ip`, `attack_type`, `severity`, `score`, and `reason`. The event ID may be a
string or an integer; the returned `event_id` is a string. `related_logs` is an
optional list of log dictionaries. The returned dictionary has the
`InvestigationOut` fields and a `source` value of `rules`, `llm`, or `error`.
The function returns a safe `source: "error"` result instead of raising if
input validation or analysis fails.

## Example

This SQLi example uses the same fake detection and logs as the demo. With no
Google API key configured, this is the exact rule-based output:

```python
from investigation.api import get_investigation

detection = {
    "event_id": "demo_sqli",
    "ip": "198.51.100.10",
    "attack_type": "sqli",
    "severity": "high",
    "score": 0.94,
    "reason": "SQLi marker detected.",
}
related_logs = [
    {
        "event_id": "1",
        "time": "2026-12-02T10:00:00",
        "ip": "198.51.100.10",
        "method": "GET",
        "url": "/search?q=UNION%20SELECT",
        "status": 403,
        "payload": "UNION SELECT",
        "label": "sqli",
    },
    {
        "event_id": "2",
        "time": "2026-12-02T10:00:10",
        "ip": "198.51.100.10",
        "method": "GET",
        "url": "/items?id=DROP%20TABLE",
        "status": 500,
        "payload": "DROP TABLE",
        "label": "sqli",
    },
]

result = get_investigation(detection, related_logs)
```

Result:

```json
{
  "event_id": "demo_sqli",
  "risk_level": "high",
  "confidence": 0.94,
  "explanation": "IP 198.51.100.10 sent 2 SQLi payloads in 10 seconds, matching UNION SELECT.",
  "evidence": [
    "Detection reason: SQLi marker detected.",
    "Detection severity: high; confidence score: 0.94.",
    "Related log events from IP 198.51.100.10: 2.",
    "IP 198.51.100.10 sent 2 SQLi payloads in 10 seconds, matching UNION SELECT."
  ],
  "recommended_focus": "Review the targeted endpoint, database activity, and input parameterization.",
  "source": "rules"
}
```

Evidence values are computed from the detection and logs; they are not guessed.
