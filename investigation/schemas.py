"""Typed data shapes for MicroSOC logs, detections, and investigations."""

from typing import Literal, TypedDict


LogLabel = Literal["normal", "sqli", "xss", "brute_force", "traffic_spike"]
AttackType = Literal["sqli", "xss", "brute_force", "traffic_spike"]
Severity = Literal["low", "medium", "high", "critical"]


class LogEvent(TypedDict):
    time: str
    ip: str
    method: str
    url: str
    status: int
    payload: str
    label: LogLabel


class Detection(TypedDict):
    event_id: str
    ip: str
    attack_type: AttackType
    severity: Severity
    score: float
    reason: str


class InvestigationReport(TypedDict):
    event_id: str
    attack_type: AttackType
    severity: Severity
    score: float
    summary: str
    evidence: list[str]
    next_steps: list[str]
