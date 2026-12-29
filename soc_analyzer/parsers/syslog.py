from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..models import Event
from ..safety import check_file, open_text
from ..timeutil import parse_syslog_timestamp
from . import common

SUFFIXES = (".syslog",)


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
            yield classify(header, stamp)


def classify(header, stamp):
    message = header["message"]
    program = header["program"]
    event = Event(
        timestamp=stamp,
        source="syslog",
        action="log",
        host=header["host"],
        message=f"{program}: {message}" if program else message,
        extra={"program": program},
    )

    sudo = common.SUDO.match(message)
    if sudo:
        event.action = "sudo_command"
        event.user = sudo["user"]
        event.command = sudo["command"]
        event.extra["target_user"] = sudo["target"] or "root"
        return event

    created = common.USERADD.search(message)
    if created:
        event.action = "user_created"
        event.user = created["user"]
        return event

    edit = common.CRON_EDIT.search(message)
    if edit:
        event.action = "cron_modified"
        event.user = edit["user"]
        return event

    if "crontab" in message.lower():
        event.action = "cron_modified"
        event.user = header["host"]
        return event

    return event
