from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc

_FRACTION = re.compile(r"(\.\d{6})\d+")

_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y-%m-%d",
)

_SYSLOG_FORMATS = ("%b %d %H:%M:%S", "%b %d %Y %H:%M:%S")


def parse_timestamp(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    if text.isdigit() and len(text) in (10, 13):
        seconds = int(text) / (1000 if len(text) == 13 else 1)
        return datetime.fromtimestamp(seconds, UTC)
    if text.endswith("Z"):
        text = text[:-1] + "+0000"
    text = _FRACTION.sub(r"\1", text)
    for fmt in _FORMATS:
        try:
            stamp = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
        return stamp.astimezone(UTC)
    return None


def parse_syslog_timestamp(
    value: str, year: int | None = None, reference: datetime | None = None
) -> datetime | None:
    text = " ".join((value or "").split())
    if not text:
        return None
    for fmt in _SYSLOG_FORMATS:
        try:
            stamp = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if "%Y" not in fmt:
            assumed = year or (reference.year if reference else datetime.now(UTC).year)
            stamp = stamp.replace(year=assumed)
        stamp = stamp.replace(tzinfo=UTC)
        if reference is not None and stamp - reference > timedelta(days=2):
            stamp = stamp.replace(year=stamp.year - 1)
        return stamp
    return None


def format_utc(stamp: datetime | None) -> str:
    if stamp is None:
        return "unknown"
    return stamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def format_clock(stamp: datetime | None) -> str:
    if stamp is None:
        return "unknown"
    return stamp.astimezone(UTC).strftime("%H:%M:%SZ")
