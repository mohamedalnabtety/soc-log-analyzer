from __future__ import annotations

import re
from dataclasses import dataclass

IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"

HEADER = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?"
    r"(?P<message>.*)$"
)

FAILED_PASSWORD = re.compile(
    rf"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>{IPV4})"
)
ACCEPTED_LOGIN = re.compile(
    rf"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>{IPV4})"
)
INVALID_USER = re.compile(rf"Invalid user (?P<user>\S+) from (?P<ip>{IPV4})")
AUTH_FAILURE = re.compile(
    rf"authentication failure;.*?(?:rhost=(?P<ip>{IPV4}))?.*?\buser=(?P<user>\S+)"
)
SUDO = re.compile(
    r"^(?P<user>[\w.@-]+)\s*:\s*(?:TTY=(?P<tty>\S+)\s*;\s*)?"
    r"(?:PWD=(?P<pwd>\S+)\s*;\s*)?(?:USER=(?P<target>\S+)\s*;\s*)?"
    r"COMMAND=(?P<command>.+)$"
)
USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
CRON_EDIT = re.compile(r"\((?P<user>[^)]+)\)\s+(?:BEGIN|REPLACE|END)\s+EDIT")


@dataclass
class Line:
    timestamp_text: str
    host: str
    program: str
    message: str
