from __future__ import annotations

import json
from pathlib import Path

from soc_analyzer.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "SOC-WIN-001" in out
    assert "16 rules" in out


def test_rules_command_json(capsys):
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 16
    assert payload[0]["mitre_technique"].startswith("T")


def test_analyze_writes_json_report(tmp_path, capsys):
    target = tmp_path / "out.json"
    assert main(["analyze", str(SAMPLES), "--format", "json", "--output", str(target)]) == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["summary"]["event_count"] == 53
    assert "report written to" in capsys.readouterr().out


def test_analyze_writes_html_report(tmp_path):
    target = tmp_path / "out.html"
    assert main(["analyze", str(SAMPLES), "--format", "html", "--output", str(target)]) == 0
    assert "SOC Log Analysis Report" in target.read_text(encoding="utf-8")


def test_analyze_text_to_stdout(capsys):
    assert main(["analyze", str(SAMPLES), "--color", "never"]) == 0
    assert "SOC-WIN-001" in capsys.readouterr().out


def test_missing_path_reports_error(capsys):
    assert main(["analyze", "/nonexistent/logs"]) == 2
    assert "error:" in capsys.readouterr().err


def test_min_severity_option(capsys):
    assert main(["analyze", str(SAMPLES), "--color", "never", "--min-severity", "critical"]) == 0
    out = capsys.readouterr().out
    assert "CRITICAL" in out
    assert "MEDIUM" not in out
