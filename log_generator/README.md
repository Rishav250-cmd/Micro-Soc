# MicroSOC log generator

Generate synthetic web log events labeled `normal`, `sqli`, `xss`,
`brute_force`, or `traffic_spike`. Events use the shared fields `time`, `ip`,
`method`, `url`, `status`, `payload`, and `label`.

```python
from datetime import datetime

from log_generator.export import export_csv, export_json
from log_generator.generator import generate_logs

events = generate_logs(
    count=100,
    start_time=datetime(2026, 11, 29, 10, 0, 0),
    seed=7,
)
export_json(events, "sample_logs.json")
export_csv(events, "sample_logs.csv")
```

`attack_ratio` sets the chance that each event receives an attack label (default
`0.2`). Pass `0` for only normal events and `1` for only attack events. A seed
makes the selected patterns repeatable.
