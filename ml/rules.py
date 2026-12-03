from collections import defaultdict,deque
import re
from urllib.parse import unquote

sqli_patterns = ["union select", "or 1=1", "or '1'='1'", "drop table","sleep(", "benchmark(", "'--", ";--"]
sqli_tautology = re.compile(
    r"\bor\s+(?P<quote>['\"])(?P<value>[^'\"]+)(?P=quote)"
    r"\s*=\s*(?P=quote)(?P=value)(?P=quote)?",
    re.IGNORECASE,
)
xss_patterns = ["<script", "onerror=", "onload=", "javascript:","alert(", "<svg", "<iframe", "document.cookie"]
login_words = ["login", "auth", "signin"]

class RuleEngine:
    def __init__(self):
        self.failed_logins=defaultdict(deque)
        self.req_times=defaultdict(deque)

    def check(self,log,ts):
        ip=log["ip"]
        url=log.get("url") or ""
        payload=log.get("payload") or ""
        status=int(log.get("status",200))
        text=unquote(f"{url} {payload}").lower()

        for pat in sqli_patterns:
            if pat in text:
                return "sql_injection",0.96,f"matched sql_injection pattern: {pat}"
        if sqli_tautology.search(text):
            return "sql_injection",0.96,"matched SQL tautology pattern"


        for pat in xss_patterns:
            if pat in text:
                return "xss",0.96,f"matched xss pattern: {pat}"

        if status==401 and any(w in url.lower() for w in login_words):
            q=self.failed_logins[ip]
            q.append(ts)
            while q and ts-q[0]>10:
                q.popleft()
            if len(q)>=5:
                return "brute_force",0.96,f"{len(q)} failed logins in 10s"


        rq=self.req_times[ip]
        rq.append(ts)
        while rq and ts-rq[0]>5:
            rq.popleft()
        if len(rq)>=15:
            return "traffic_spike",0.96,f"{len(rq)} requests in 5s"
        return None,0.0,""
