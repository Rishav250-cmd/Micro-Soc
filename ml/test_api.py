import requests

BASE = "http://127.0.0.1:8002"


def post_log(log):
    res = requests.post(f"{BASE}/predict", json=log)
    res.raise_for_status()
    return res.json()


# 1. Health check
r = requests.get(f"{BASE}/health")
r.raise_for_status()
print("1. Health:", r.json())
assert r.json()["model_loaded"] is True

# 2. Normal request (LSTM path)
normal = post_log({
    "time": "2026-12-02T12:00:00Z",
    "ip": "10.0.0.1",
    "method": "GET",
    "url": "/home",
    "status": 200,
    "payload": "",
})
print("2. Normal:", normal)
assert normal["attack_type"] == "normal"

# 3. SQLi (Rule fast-path)
sqli = post_log({
    "time": "2026-12-02T12:00:02Z",
    "ip": "10.0.0.2",
    "method": "POST",
    "url": "/api/login",
    "status": 401,
    "payload": "admin' OR 1=1--",
})
print("3. SQLi:", sqli)
assert sqli["attack_type"] == "sql_injection"

# 4. XSS (Rule fast-path)
xss = post_log({
    "time": "2026-12-02T12:00:04Z",
    "ip": "10.0.0.3",
    "method": "POST",
    "url": "/comment",
    "status": 200,
    "payload": "<script>alert(1)</script>",
})
print("4. XSS:", xss)
assert xss["attack_type"] == "xss"

# 5. Brute force (5 failed logins in 10s)
bf_res = None
for i in range(5):
    bf_res = post_log({
        "time": f"2026-12-02T12:01:0{i}Z",
        "ip": "10.0.0.4",
        "method": "POST",
        "url": "/api/login",
        "status": 401,
        "payload": f"pass{i}",
    })
print("5. Brute Force (#5):", bf_res)
assert bf_res["attack_type"] == "brute_force"

# 6. Traffic spike via /predict_batch (15 requests in 5s)
spike_logs = [
    {
        "time": f"2026-12-02T12:02:0{i // 4}.{i % 4}00Z",
        "ip": "10.0.0.5",
        "method": "GET",
        "url": "/products",
        "status": 200,
        "payload": "",
    }
    for i in range(15)
]
batch_res = requests.post(f"{BASE}/predict_batch", json={"logs": spike_logs})
batch_res.raise_for_status()
last_spike = batch_res.json()["results"][-1]
print("6. Traffic Spike (#15 via batch):", last_spike)
assert last_spike["attack_type"] == "traffic_spike"

print("\nAll 6 API tests passed!")
