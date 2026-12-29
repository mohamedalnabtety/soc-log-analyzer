from __future__ import annotations

import json
from pathlib import Path

from soc_analyzer.engine import Analysis, analyze
from soc_analyzer.models import Alert, Severity
from soc_analyzer.parsers import ParseOptions
from soc_analyzer.report import render_html, render_json, render_text

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _analysis():
    return analyze(SAMPLES, ParseOptions())


def test_html_report_contains_structure():
    html = render_html(_analysis())
    assert html.startswith("<!DOCTYPE html>")
    assert "SOC Log Analysis Report" in html
    assert 'class="sev sev-critical"' in html
    assert "SOC-LNX-002" in html


def test_html_escapes_log_content():
    alert = Alert(
        rule_id="SOC-TEST-000",
        title="Escaping <check>",
        severity=Severity.HIGH,
        technique="T0000",
        technique_name="Test",
        description="<script>alert('x')</script>",
        evidence=["<img src=x onerror=alert(1)>"],
        count=1,
    )
    analysis = Analysis(
        source="<b>samples</b>",
        generated_at=_analysis().generated_at,
        files=["a.log"],
        events=[],
        alerts=[alert],
    )
    html = render_html(analysis)
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert" in html
    assert "<img src=x" not in html
    assert "&lt;b&gt;samples&lt;/b&gt;" in html


def test_json_report_is_serialisable_and_complete():
    payload = render_json(_analysis())
    text = json.dumps(payload)
    assert payload["tool"] == "soc-log-analyzer"
    assert payload["summary"]["event_count"] == 53
    assert len(payload["alerts"]) == payload["summary"]["total_alerts"]
    assert payload["rules_fired"]
    assert set(payload["alerts"][0]) == {
        "rule_id",
        "title",
        "severity",
        "mitre_technique",
        "mitre_technique_name",
        "description",
        "host",
        "user",
        "source_ip",
        "first_seen",
        "last_seen",
        "event_count",
        "evidence",
        "recommendation",
    }
    assert "SOC-LNX-002" in text


def test_text_report_lists_alerts():
    text = render_text(_analysis(), color=False)
    assert "alerts" in text
    assert "SOC-WIN-003" in text
    assert "\033[" not in text


def test_text_report_can_colour():
    assert "\033[" in render_text(_analysis(), color=True)


def test_text_report_handles_no_alerts():
    analysis = Analysis(source="x", generated_at=_analysis().generated_at, files=[], events=[], alerts=[])
    assert "No detections" in render_text(analysis)


def test_text_report_strips_terminal_control_characters():
    alert = Alert(
        rule_id="SOC-TEST-001",
        title="Terminal escape",
        severity=Severity.LOW,
        technique="T0000",
        technique_name="Test",
        description="d",
        host="web01\x1b[2J\x1b[31m",
        count=1,
    )
    analysis = Analysis(
        source="x", generated_at=_analysis().generated_at, files=[], events=[], alerts=[alert]
    )
    text = render_text(analysis, color=False)
    assert "\x1b[2J" not in text
    assert "web01" in text
