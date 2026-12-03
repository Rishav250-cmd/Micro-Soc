# MicroSOC log generator

This folder creates repeatable synthetic web logs and can send them to the
MicroSOC backend for API and detection demos.

## Generate the dataset

From the project root, run:

```sh
python3 log_generator/export.py --seed 7
```

The command creates `logs.json`, `logs.csv`, and `sample_logs.json` in the
current directory. `sample_logs.json` contains 20 mixed events for quick API
checks. Use `--output-dir path/to/folder` to choose another output folder. A
seed makes the generated data repeatable.

The seed-777 dashboard/evaluation set contains 1,200 normal logs and 732
labeled attack events across SQL injection, XSS, brute force, and traffic
spikes. This mix keeps a clean baseline while making the incident table useful
for demos; the generated data is synthetic, not production traffic.

## File formats

- `logs.json` and `sample_logs.json` are JSON lists of log event objects.
- `logs.csv` is a CSV file with one event per row and a header row.
- Each event has exactly these seven fields, in JSON or CSV:
  `time`, `ip`, `method`, `url`, `status`, `payload`, `label`.
- `time` is an ISO timestamp and `status` is an integer.

**The seven field names are locked. Do not rename or remove them.** The backend
and the other MicroSOC components depend on these shared names.

## Labels

- `normal`: ordinary browsing, with mostly successful requests.
- `sqli`: requests containing SQL injection payloads.
- `xss`: requests containing cross-site scripting payloads.
- `brute_force`: repeated failed login attempts from one IP address.
- `traffic_spike`: a burst of GET requests from one IP address.

## Send logs to the backend

Install the `requests` client if needed, then start the backend and send the
generated dataset from the project root:

```sh
python3 -m pip install requests
python3 log_generator/send_logs.py
```

The sender reads `logs.json` and posts batches of 100 to
`http://localhost:8000/logs`. Change the endpoint with `--url` and add a pause
between batches with `--delay` (seconds):

```sh
python3 log_generator/send_logs.py --url http://localhost:8000/logs --delay 0.2
```

The script prints the number accepted by the API. To view more than the API's
default 100 most recent entries, request `GET http://localhost:8000/logs?limit=3000`.
