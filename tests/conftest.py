from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from soc_analyzer.models import Event

UTC = timezone.utc
BASE = datetime(2026, 12, 20, 2, 0, 0, tzinfo=UTC)


def make_event(offset_minutes: float = 0, **kwargs) -> Event:
    data = {
        "timestamp": BASE + timedelta(minutes=offset_minutes),
        "source": "test",
        "action": "log",
    }
    data.update(kwargs)
    return Event(**data)


@pytest.fixture
def event_factory():
    return make_event
