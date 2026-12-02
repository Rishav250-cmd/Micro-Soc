from datetime import datetime
from urllib.parse import unquote
import numpy as np

SQLI_TOKS = ["'", "--", "union", "select", "or 1=1", "'1'='1","drop ", "sleep(", ";", "benchmark(", "waitfor",]
XSS_TOKS = ["<script", "onerror", "onload", "javascript:","alert(", "<svg", "<img", "document.cookie", "<iframe",]
SPEC_CH = ["'", '"', "<", ">", ";", "=", "(", ")"]
LOGIN_KEYS = ("login", "auth", "signin")

def parse_timestamp(time_str:str)->float:
    return datetime.fromisoformat(time_str.replace("Z","+00:00")).timestamp()

def extract_features(log:dict,ts:float,ip_last_time:dict):
    ip=log["ip"]
    prev_ts=ip_last_time.get(ip)

    if prev_ts is None:
        time_diff=5.0
    else:
        time_diff=float(np.clip(ts-prev_ts,0.0,60.0))
    ip_last_time[ip]=ts

    url=log.get("url") or ""
    payload=log.get("payload") or ""
    method=(log.get("method") or "GET").upper()
    status=int(log.get("status",200))

    text=unquote(f"{url} {payload}").lower()

    is_post=1.0 if method=="POST" else 0.0
    is_login=1.0 if any(k in url.lower() for k in LOGIN_KEYS) else 0.0
    is_error=1.0 if status>=400 else 0.0

    sqli_hits=float(sum(tok in text for tok in SQLI_TOKS))
    xss_hits=float(sum(tok in text for tok in XSS_TOKS))
    spec_chars=float(sum(text.count(ch) for ch in SPEC_CH))

    vec=np.array([[time_diff,float(status),is_post,float(len(url)),float(len(payload)),is_login,is_error,sqli_hits,xss_hits,spec_chars]],dtype=np.float32)
    meta={
        "time_diff":round(time_diff,3),
        "status":status,
        "sqli_hits":int(sqli_hits),
        "xss_hits":int(xss_hits),
        "special_chars":int(spec_chars)
    }
    return vec,meta