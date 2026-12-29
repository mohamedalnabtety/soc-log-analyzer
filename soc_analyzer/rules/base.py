from __future__ import annotations

from datetime import datetime, timedelta
from typing import Callable, Iterable, Sequence

from ..models import Alert, Event, Severity


class Rule:
    id = ""
    title = ""
    description = ""
    severity = Severity.MEDIUM
    technique = ""
    technique_name = ""
    recommendation = ""

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        raise NotImplementedError

    def alert(self, matched: Sequence[Event], **overrides) -> Alert:
        stamps = [event.timestamp for event in matched if event.timestamp is not None]
        return Alert(
            rule_id=self.id,
            title=self.title,
            severity=overrides.get("severity", self.severity),
            technique=self.technique,
            technique_name=self.technique_name,
            description=self.description,
            host=overrides.get("host") or _first(matched, "host"),
            user=overrides.get("user") or _first(matched, "user"),
            source_ip=overrides.get("source_ip") or _first(matched, "source_ip"),
            first_seen=min(stamps) if stamps else None,
            last_seen=max(stamps) if stamps else None,
            count=overrides.get("count", len(matched)),
            evidence=overrides.get("evidence") or [event.summary() for event in matched[:5]],
            recommendation=overrides.get("recommendation") or self.recommendation,
        )


def _first(events: Iterable[Event], attribute: str) -> str:
    for event in events:
        value = getattr(event, attribute, "")
        if value:
            return value
    return ""


def select(events: Sequence[Event], *actions: str) -> list[Event]:
    wanted = set(actions)
    return [event for event in events if event.action in wanted]


def group_by(events: Sequence[Event], key: Callable[[Event], tuple]) -> dict[tuple, list[Event]]:
    groups: dict[tuple, list[Event]] = {}
    for event in events:
        groups.setdefault(key(event), []).append(event)
    for items in groups.values():
        items.sort(key=lambda item: item.timestamp or datetime.min.replace(tzinfo=None))
    return groups


def windows(events: Sequence[Event], window_minutes: int, min_size: int) -> list[list[Event]]:
    ordered = sorted(
        (event for event in events if event.timestamp is not None),
        key=lambda event: event.timestamp,
    )
    span = timedelta(minutes=window_minutes)
    clusters: list[list[Event]] = []
    start = 0
    while start < len(ordered):
        end = start
        while end + 1 < len(ordered) and ordered[end + 1].timestamp - ordered[start].timestamp <= span:
            end += 1
        if end - start + 1 >= min_size:
            clusters.append(ordered[start : end + 1])
            start = end + 1
        else:
            start += 1
    return clusters


def followed_by(
    failures: Sequence[Event], successes: Sequence[Event], window_minutes: int
) -> list[Event]:
    span = timedelta(minutes=window_minutes)
    matched: list[Event] = []
    for failure in failures:
        if failure.timestamp is None:
            continue
        for success in successes:
            if success.timestamp is None:
                continue
            delta = success.timestamp - failure.timestamp
            if timedelta(0) <= delta <= span:
                if success not in matched:
                    matched.append(success)
                break
    return matched
