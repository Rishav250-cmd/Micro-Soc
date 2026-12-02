from enum import Enum


class AttackType(str, Enum):
    SQL_INJECTION = "SQL Injection"
    XSS = "XSS"
    BRUTE_FORCE = "Brute Force"
    TRAFFIC_SPIKE = "Traffic Spike"
    ABNORMAL_TRAFFIC = "Abnormal Traffic"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ResponseAction(str, Enum):
    ALERT = "alert"
    RATE_LIMIT = "rate_limit"
    BLOCK_IP = "block_ip"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    NOT_REQUIRED = "not_required"


class IncidentStatus(str, Enum):
    OPEN = "open"
    MITIGATED = "mitigated"
    SKIPPED = "skipped"
    FAILED = "failed"


# Actions that always require human-in-the-loop approval before execution
HIGH_IMPACT_ACTIONS = {ResponseAction.BLOCK_IP.value}

# ID formatting
INCIDENT_ID_PREFIX = "inc_"

# Score bounds expected from rules + LSTM /predict API
SCORE_MIN = 0.0
SCORE_MAX = 1.0