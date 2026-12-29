from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .models import Alert, Event, Severity
from .parsers import ParseOptions, parse_path
from .rules import builtin_rules
from .timeutil import UTC


@dataclass
class Analysis:
    source: str
    generated_at: datetime
    files: list[str]
    events: list[Event]
    alerts: list[Alert]

    @property
    def time_range(self) -> tuple[datetime | None, datetime | None]:
        stamps = [event.timestamp for event in self.events if event.timestamp is not None]
        if not stamps:
            return None, None
        return min(stamps), max(stamps)

    def severity_counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for alert in self.alerts:
            counts[alert.severity.value] += 1
        return counts

    def rule_breakdown(self) -> list[tuple[str, str, str, str, int]]:
        rows: dict[str, tuple[str, str, str, str, int]] = {}
        for alert in self.alerts:
            previous = rows.get(alert.rule_id)
            count = (previous[4] if previous else 0) + 1
            rows[alert.rule_id] = (
                alert.rule_id,
                alert.title,
                alert.severity.value,
                f"{alert.technique} {alert.technique_name}",
                count,
            )
        return sorted(rows.values(), key=lambda row: (Severity(row[2]).rank, row[0]))

    def summary(self) -> dict:
        start, end = self.time_range
        return {
            "total_alerts": len(self.alerts),
            "by_severity": self.severity_counts(),
            "event_count": len(self.events),
            "file_count": len(self.files),
            "first_event": start.isoformat() if start else None,
            "last_event": end.isoformat() if end else None,
        }


def analyze(path: Path, options: ParseOptions, min_severity: Severity = Severity.INFO) -> Analysis:
    events, files = parse_path(path, options)
    alerts: list[Alert] = []
    for rule in builtin_rules():
        alerts.extend(rule.evaluate(events))
    alerts = [alert for alert in alerts if alert.severity.rank <= min_severity.rank]
    alerts.sort(key=lambda alert: alert.sort_key())
    return Analysis(
        source=str(path),
        generated_at=datetime.now(UTC),
        files=files,
        events=events,
        alerts=alerts,
    )
