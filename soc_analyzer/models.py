from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .timeutil import format_utc


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def severity_from_name(name: str) -> Severity:
    for severity in Severity:
        if severity.value == (name or "").strip().lower():
            return severity
    raise ValueError(f"unknown severity: {name}")


@dataclass
class Event:
    timestamp: datetime | None = None
    source: str = ""
    action: str = ""
    host: str = ""
    user: str = ""
    source_ip: str = ""
    event_id: str = ""
    message: str = ""
    process: str = ""
    path: str = ""
    command: str = ""
    logon_type: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.message or self.command

    def summary(self) -> str:
        stamp = format_utc(self.timestamp)
        parts = [stamp, self.host or "-", self.user or "-", self.source_ip or "-"]
        label = self.text or self.action
        if len(label) > 140:
            label = label[:137] + "..."
        return " | ".join(parts) + " | " + label


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: Severity
    technique: str
    technique_name: str
    description: str
    host: str = ""
    user: str = ""
    source_ip: str = ""
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    count: int = 0
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""

    def sort_key(self) -> tuple[int, int, float]:
        stamp = self.first_seen.timestamp() if self.first_seen else float("inf")
        return (self.severity.rank, -self.count, stamp)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "mitre_technique": self.technique,
            "mitre_technique_name": self.technique_name,
            "description": self.description,
            "host": self.host,
            "user": self.user,
            "source_ip": self.source_ip,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_count": self.count,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }
