import requests, datetime as dt
base = "http://localhost:8000/logs"
t0 = dt.datetime(2026, 11, 29, 11, 0, 0)

# Brute force: 6 failed logins in 30 seconds
for i in range(6):
    requests.post(base, json={"time": (t0 + dt.timedelta(seconds=i*5)).isoformat(),
        "ip": "10.0.0.77", "method": "POST", "url": "/login",
        "status": 401, "payload": "user=admin", "label": "brute_force"})

# Traffic spike: 60 requests within 6 seconds
t1 = dt.datetime(2026, 11, 29, 12, 0, 0)
for i in range(60):
    requests.post(base, json={"time": (t1 + dt.timedelta(milliseconds=i*100)).isoformat(),
        "ip": "10.0.0.88", "method": "GET", "url": "/home",
        "status": 200, "payload": "", "label": "spike"})