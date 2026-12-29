from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from ..models import Event
from ..safety import DEFAULT_MAX_FILE_MB, UnsafeInput, check_file
from . import auth_log, csv_events, syslog, windows_json, windows_xml

PARSERS = (windows_json, windows_xml, auth_log, syslog, csv_events)

SUPPORTED_SUFFIXES = {
    ".json",
    ".jsonl",
    ".ndjson",
    ".xml",
    ".log",
    ".syslog",
    ".csv",
    ".txt",
}

_SAMPLE_BYTES = 8192


@dataclass
class ParseOptions:
    max_file_mb: int = DEFAULT_MAX_FILE_MB
    year: int | None = None


def detect_parser(path: Path):
    suffix = path.suffix.lower()
    head = _sample(path).lstrip()
    first_line = head.splitlines()[0] if head else ""

    if suffix in windows_json.SUFFIXES or head.startswith(("[", "{")):
        return windows_json
    if suffix in windows_xml.SUFFIXES or head.startswith("<"):
        return windows_xml
    if suffix in csv_events.SUFFIXES or first_line.count(",") >= 2:
        return csv_events
    if any(marker in head for marker in ("sshd", "sudo:", "useradd", "crontab[")):
        return auth_log
    return syslog


def parse_file(path: Path, options: ParseOptions) -> list[Event]:
    check_file(path, options.max_file_mb)
    parser = detect_parser(path)
    return list(parser.parse(path, options))


def parse_path(path: Path, options: ParseOptions) -> tuple[list[Event], list[str]]:
    if path.is_dir():
        files = sorted(
            item for item in path.rglob("*") if item.is_file() and item.suffix.lower() in SUPPORTED_SUFFIXES
        )
        if not files:
            raise UnsafeInput(f"no supported log files under {path}")
    else:
        files = [path]

    events: list[Event] = []
    for file in files:
        events.extend(parse_file(file, options))
    events.sort(key=lambda event: (event.timestamp is None, event.timestamp))
    return events, [str(file) for file in files]


def _sample(path: Path) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read(_SAMPLE_BYTES)
