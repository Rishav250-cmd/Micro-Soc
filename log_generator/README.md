# MicroSOC log generator

Generate synthetic web log events labeled `normal`, `sqli`, `xss`,
`brute_force`, or `traffic_spike`. Events use the shared fields `time`, `ip`,
`method`, `url`, `status`, `payload`, and `label`.

```python
from datetime import datetime

from log_generator.export import export_csv, export_json
from log_generator.generator import generate_normal_logs

events = generate_normal_logs(
    n=100,
    start_time=datetime(2026, 11, 29, 10, 0, 0),
    seed=7,
)
export_json(events, "sample_logs.json")
export_csv(events, "sample_logs.csv")
```

The normal generator uses mostly `GET` requests, a smaller number of `POST`
login requests, and irregular timestamps 1 to 30 seconds apart. Pass the same
seed to get the same events again. Run `python3 log_generator/generator.py` to
print a ten-event example. `generate_logs` remains available for mixed normal
and attack samples.
