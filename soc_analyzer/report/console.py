from __future__ import annotations

import re

from ..engine import Analysis
from ..models import Severity
from ..timeutil import format_clock, format_utc

_CONTROL = re.compile(r"[\x00-\x1f\x7f\x9b]")

COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[34m",
    "info": "\033[90m",
}
RESET = "\033[0m"
DIM = "\033[90m"
BOLD = "\033[1m"


def render_text(analysis: Analysis, color: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    def label(text: str) -> str:
        return paint(text, BOLD)

    def field(name: str, value: str) -> str:
        return f"  {paint(f'{name:<10}', BOLD)} {value}"

    start, end = analysis.time_range
    lines = [
        f"{label('soc-log-analyzer')}   {format_utc(analysis.generated_at)}",
        "",
        field("source", analysis.source),
        field("files", str(len(analysis.files))),
        field("events", f"{len(analysis.events):,}"),
        field("window", f"{format_utc(start)} to {format_utc(end)}"),
        "",
    ]

    counts = analysis.severity_counts()
    summary = "   ".join(
        paint(f"{counts[severity.value]} {severity.value}", COLORS[severity.value])
        for severity in Severity
        if counts[severity.value]
    )
    lines.append(f"  {label(str(len(analysis.alerts)) + ' alerts')}   {summary or 'none'}")
    lines.append("")

    if not analysis.alerts:
        lines.append("  No detections in the supplied logs.")
        return "\n".join(lines).rstrip() + "\n"

    for alert in analysis.alerts:
        severity = alert.severity.value
        badge = paint(f"{severity.upper():<9}", COLORS[severity])
        title = _short(alert.title, 52)
        lines.append(f"{badge} {paint(alert.rule_id, BOLD)}  {title:<52}  {paint(alert.technique, DIM)}")

        who = _short(" | ".join(part for part in (alert.host, alert.user, alert.source_ip) if part), 60)
        events = f"{alert.count} event{'s' if alert.count != 1 else ''}"
        when = format_utc(alert.first_seen)
        if alert.last_seen and alert.last_seen != alert.first_seen:
            when += f" to {format_clock(alert.last_seen)}"
        lines.append(f"          {who:<60}  {events:<9}  {when}")
        lines.append("")

    lines.append(paint("Full evidence and response steps: run again with --format html or --format json.", DIM))
    return "\n".join(lines).rstrip() + "\n"


def _short(value: str, limit: int) -> str:
    text = _CONTROL.sub("?", value)
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "~"
