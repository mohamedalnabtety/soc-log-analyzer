from __future__ import annotations

from ..models import Event
from ..timeutil import parse_timestamp

ACTIONS = {
    "4624": "logon_success",
    "4625": "logon_failed",
    "4634": "logoff",
    "4648": "logon_explicit_credentials",
    "4672": "special_privileges_assigned",
    "4688": "process_start",
    "4720": "account_created",
    "4722": "account_enabled",
    "4725": "account_disabled",
    "4728": "group_member_added",
    "4732": "group_member_added",
    "4756": "group_member_added",
    "4740": "account_locked",
    "1102": "log_cleared",
    "104": "log_cleared",
    "7045": "service_installed",
}

LABELS = {
    "logon_success": "successful logon",
    "logon_failed": "failed logon",
    "logoff": "logoff",
    "logon_explicit_credentials": "logon with explicit credentials",
    "special_privileges_assigned": "special privileges assigned",
    "process_start": "process created",
    "account_created": "user account created",
    "account_enabled": "user account enabled",
    "account_disabled": "user account disabled",
    "group_member_added": "member added to privileged group",
    "account_locked": "account locked out",
    "log_cleared": "audit log cleared",
    "service_installed": "service installed",
    "log": "event",
}

_NOISE_VALUES = {"-", "", "::1", "127.0.0.1"}


def _clean(value: str) -> str:
    text = (value or "").strip()
    return "" if text in _NOISE_VALUES else text


def build_event(fields: dict[str, str]) -> Event:
    event_id = fields.get("Id", "").strip()
    action = ACTIONS.get(event_id, "log")
    user = _clean(fields.get("TargetUserName", "") or fields.get("SubjectUserName", ""))
    extra: dict[str, str] = {}

    if action == "group_member_added":
        member = _clean(fields.get("MemberName", ""))
        extra["group"] = user
        user = member or user
    if action == "account_created":
        extra["actor"] = _clean(fields.get("SubjectUserName", ""))

    event = Event(
        timestamp=parse_timestamp(fields.get("TimeCreated", "")),
        source="windows",
        action=action,
        event_id=event_id,
        host=_clean(fields.get("Computer", "") or fields.get("MachineName", "")),
        user=user,
        source_ip=_clean(fields.get("IpAddress", "")),
        process=_clean(fields.get("NewProcessName", "") or fields.get("ProcessName", "")),
        command=_clean(fields.get("CommandLine", "")),
        logon_type=_clean(fields.get("LogonType", "")),
        extra=extra,
    )
    event.path = _clean(fields.get("TargetFilename", "")) or event.process
    message = _clean(fields.get("Message", ""))
    event.message = message or _describe(action, event)
    return event


def _describe(action: str, event: Event) -> str:
    label = LABELS.get(action, "event")
    bits = [label]
    if event.user:
        bits.append(f"user={event.user}")
    if event.source_ip:
        bits.append(f"ip={event.source_ip}")
    if event.logon_type:
        bits.append(f"logon_type={event.logon_type}")
    if event.extra.get("group"):
        bits.append(f"group={event.extra['group']}")
    if event.command:
        bits.append(f"command={event.command}")
    elif event.process:
        bits.append(f"process={event.process}")
    if event.event_id:
        bits.append(f"id={event.event_id}")
    return " ".join(bits)
