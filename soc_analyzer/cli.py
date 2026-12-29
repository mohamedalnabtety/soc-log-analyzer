from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import analyze
from .models import Severity, severity_from_name
from .parsers import ParseOptions
from .report import render_html, render_json, render_text
from .rules import builtin_rules
from .safety import UnsafeInput


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-analyzer",
        description="Parse Windows, Linux and CSV security logs and report detections.",
    )
    parser.add_argument("--version", action="version", version=f"soc-log-analyzer {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("analyze", help="analyze a log file or a directory of logs")
    run.add_argument("path", type=Path, help="log file or directory")
    run.add_argument(
        "--format",
        choices=("text", "html", "json"),
        default="text",
        help="report format (default: text, printed to stdout)",
    )
    run.add_argument("--output", type=Path, help="write the report here instead of stdout")
    run.add_argument(
        "--min-severity",
        default="info",
        choices=[severity.value for severity in Severity],
        help="drop alerts below this severity (default: info)",
    )
    run.add_argument("--max-file-mb", type=int, default=100, help="refuse files larger than this (default: 100)")
    run.add_argument("--year", type=int, help="year to assume for log lines that carry no year")
    run.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="ANSI colors in text output (default: auto, only when writing to a terminal)",
    )

    rules = subparsers.add_parser("rules", help="list the detection rules")
    rules.add_argument("--format", choices=("table", "json"), default="table")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _print_rules(args.format)
    return _analyze(args)


def _analyze(args) -> int:
    options = ParseOptions(max_file_mb=args.max_file_mb, year=args.year)
    try:
        analysis = analyze(args.path, options, severity_from_name(args.min_severity))
    except UnsafeInput as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    color = _use_color(args.color, args.output)
    if args.format == "text":
        text = render_text(analysis, color=color)
        _emit(text, args.output)
        return 0

    if args.format == "json":
        body = json.dumps(render_json(analysis), indent=2, ensure_ascii=False) + "\n"
    else:
        body = render_html(analysis)

    suffix = "html" if args.format == "html" else "json"
    target = args.output or args.path.with_name(f"{args.path.name}-report.{suffix}")
    target.write_text(body, encoding="utf-8")
    _emit(render_text(analysis, color=color), None)
    print(f"report written to {target}")
    return 0


def _use_color(mode: str, output: Path | None) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    return output is None and sys.stdout.isatty()


def _emit(text: str, output: Path | None) -> None:
    if output is None:
        print(text, end="")
    else:
        output.write_text(text, encoding="utf-8")


def _print_rules(format_name: str) -> int:
    rules = builtin_rules()
    if format_name == "json":
        payload = [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity.value,
                "mitre_technique": rule.technique,
                "mitre_technique_name": rule.technique_name,
                "description": rule.description,
            }
            for rule in rules
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"{'RULE':<13}{'SEVERITY':<10}{'ATT&CK':<12}DETECTION")
    for rule in rules:
        print(f"{rule.id:<13}{rule.severity.value:<10}{rule.technique:<12}{rule.title}")
    print(f"\n{len(rules)} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
