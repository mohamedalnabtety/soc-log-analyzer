from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..models import Event
from ..safety import check_file, open_text
from ..timeutil import parse_syslog_timestamp
from . import common

SUFFIXES = (".log",)


def parse(path: Path, options) -> Iterator[Event]:
    check_file(path, options.max_file_mb)
    reference = None
    with open_text(path) as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            header = common.HEADER.match(line)
            if header is None:
                continue
            stamp = parse_syslog_timestamp(header["timestamp"], options.year, reference)
            if stamp is not None:
                reference = stamp
            event = classify(header, stamp)
            if event is not None:
                yield event


def classify(header, stamp):
    message = header["message"]
    host = header["host"]

    sudo = common.SUDO.match(message)
    if sudo:
        event = Event(
            timestamp=stamp,
            source="auth.log",
            action="sudo_command",
            host=host,
            user=sudo["user"],
            command=sudo["command"],
            message=message,
        )
        event.extra["target_user"] = sudo["target"] or "root"
        return event

    failed = common.FAILED_PASSWORD.search(message)
    if failed:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="ssh_login_failed",
            host=host,
            user=failed["user"],
            source_ip=failed["ip"],
            message=message,
        )

    accepted = common.ACCEPTED_LOGIN.search(message)
    if accepted:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="ssh_login_success",
            host=host,
            user=accepted["user"],
            source_ip=accepted["ip"],
            message=message,
        )

    invalid = common.INVALID_USER.search(message)
    if invalid:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="ssh_login_failed",
            host=host,
            user=invalid["user"],
            source_ip=invalid["ip"],
            message=message,
        )

    failure = common.AUTH_FAILURE.search(message)
    if failure:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="logon_failed",
            host=host,
            user=failure["user"],
            source_ip=failure["ip"] or "",
            message=message,
        )

    created = common.USERADD.search(message)
    if created:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="user_created",
            host=host,
            user=created["user"],
            message=message,
        )

    edit = common.CRON_EDIT.search(message)
    if edit:
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="cron_modified",
            host=host,
            user=edit["user"],
            message=message,
        )

    if header["program"] in ("sshd", "sudo", "useradd", "usermod", "groupadd", "crontab", "su"):
        return Event(
            timestamp=stamp,
            source="auth.log",
            action="log",
            host=host,
            message=message,
        )
    return None
