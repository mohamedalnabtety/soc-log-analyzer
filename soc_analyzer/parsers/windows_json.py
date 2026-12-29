from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

from ..models import Event
from ..safety import UnsafeInput, check_file, open_text
from .windows_common import build_event

SUFFIXES = (".json", ".jsonl", ".ndjson")

_TIMESTAMP_KEYS = ("TimeCreated", "SystemTime", "timestamp", "@timestamp")
_EVENT_ID_KEYS = ("Id", "EventID", "event_id")
_FLAT_FIELDS = (
    "Computer",
    "MachineName",
    "TargetUserName",
    "SubjectUserName",
    "MemberName",
    "IpAddress",
    "LogonType",
    "NewProcessName",
    "ProcessName",
    "CommandLine",
    "TargetFilename",
    "Message",
)


def parse(path: Path, options) -> Iterator[Event]:
    check_file(path, options.max_file_mb)
    with open_text(path) as handle:
        head = handle.read(4096).lstrip()
        handle.seek(0)
        if head.startswith("["):
            records = json.load(handle)
            if not isinstance(records, list):
                raise UnsafeInput(f"{path} does not contain a JSON array of events")
            for record in records:
                if isinstance(record, dict):
                    yield build_event(extract_fields(record))
        else:
            for number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise UnsafeInput(f"{path} line {number}: {error.msg}") from error
                if isinstance(record, dict):
                    yield build_event(extract_fields(record))


def extract_fields(record: dict) -> dict[str, str]:
    fields: dict[str, str] = {}

    for key in _TIMESTAMP_KEYS:
        value = _lookup(record, key)
        if isinstance(value, dict):
            value = value.get("SystemTime") or value.get("@timestamp") or ""
        if value:
            fields["TimeCreated"] = str(value)
            break

    for key in _EVENT_ID_KEYS:
        value = _lookup(record, key)
        if value not in (None, ""):
            fields["Id"] = str(value)
            break

    event_data = _lookup(record, "EventData") or _lookup(record, "Data") or {}
    if isinstance(event_data, list):
        event_data = {item.get("Name"): item.get("Value") for item in event_data if isinstance(item, dict)}
    if isinstance(event_data, dict):
        for name, value in event_data.items():
            if name is None or value is None:
                continue
            fields.setdefault(str(name), str(value))

    for name in _FLAT_FIELDS:
        value = _lookup(record, name)
        if value not in (None, "") and not isinstance(value, (dict, list)):
            fields.setdefault(name, str(value))

    return fields


def _lookup(record: dict, name: str):
    target = name.lower()
    for key, value in record.items():
        if str(key).lower() == target:
            return value
    return None
