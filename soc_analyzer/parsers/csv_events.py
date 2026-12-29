from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterator

from ..models import Event
from ..safety import UnsafeInput, check_file, open_text
from ..timeutil import parse_timestamp

SUFFIXES = (".csv",)

FIELD_ALIASES = {
    "timestamp": ("timestamp", "time", "ts", "datetime", "date", "event_time"),
    "host": ("host", "hostname", "computer", "machine", "device"),
    "user": ("user", "username", "account", "target_user", "user_name"),
    "source_ip": ("source_ip", "src_ip", "ip", "remote_ip", "client_ip", "address"),
    "action": ("event", "action", "event_type", "activity", "event_id"),
    "process": ("process", "process_name", "image", "program"),
    "path": ("path", "image_path", "file", "file_path"),
    "command": ("command", "command_line", "cmdline", "args"),
    "message": ("message", "msg", "details", "description", "summary"),
}

ACTION_ALIASES = {
    "logon_failed": "logon_failed",
    "failed_logon": "logon_failed",
    "failed_login": "logon_failed",
    "4625": "logon_failed",
    "logon_success": "logon_success",
    "successful_logon": "logon_success",
    "login_success": "logon_success",
    "4624": "logon_success",
    "process_start": "process_start",
    "process_created": "process_start",
    "4688": "process_start",
    "account_created": "account_created",
    "user_created": "account_created",
    "4720": "account_created",
    "log_cleared": "log_cleared",
    "1102": "log_cleared",
    "account_locked": "account_locked",
    "4740": "account_locked",
    "group_member_added": "group_member_added",
    "4728": "group_member_added",
}

_MAX_FIELD_BYTES = 1024 * 1024


def parse(path: Path, options) -> Iterator[Event]:
    check_file(path, options.max_file_mb)
    csv.field_size_limit(_MAX_FIELD_BYTES)
    with open_text(path) as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise UnsafeInput(f"{path} has no header row")
        mapping = _build_mapping(reader.fieldnames)
        if "timestamp" not in mapping.values() and "action" not in mapping.values():
            raise UnsafeInput(f"{path} has no timestamp or event column")
        for row in reader:
            yield _to_event(row, mapping)


def _build_mapping(fieldnames) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for name in fieldnames:
        if name is None:
            continue
        lowered = name.strip().lower().replace(" ", "_").replace("-", "_")
        for canonical, aliases in FIELD_ALIASES.items():
            if lowered in aliases and canonical not in mapping.values():
                mapping[name] = canonical
                break
    return mapping


def _to_event(row: dict, mapping: dict[str, str]) -> Event:
    values = {mapping[key]: (value or "").strip() for key, value in row.items() if key in mapping}
    action = normalize_action(values.get("action", ""))
    event = Event(
        timestamp=parse_timestamp(values.get("timestamp", "")),
        source="csv",
        action=action,
        host=values.get("host", ""),
        user=values.get("user", ""),
        source_ip=values.get("source_ip", ""),
        process=values.get("process", ""),
        path=values.get("path", ""),
        command=values.get("command", ""),
        message=values.get("message", ""),
    )
    if not event.message:
        bits = [action]
        if event.user:
            bits.append(f"user={event.user}")
        if event.source_ip:
            bits.append(f"ip={event.source_ip}")
        if event.path:
            bits.append(f"path={event.path}")
        event.message = " ".join(bits)
    return event


def normalize_action(value: str) -> str:
    key = (value or "").strip().lower().replace(" ", "_").replace("-", "_")
    return ACTION_ALIASES.get(key, key or "log")
