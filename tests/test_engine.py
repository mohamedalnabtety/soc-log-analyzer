from __future__ import annotations

from pathlib import Path

from soc_analyzer.engine import analyze
from soc_analyzer.models import Severity
from soc_analyzer.parsers import ParseOptions
from soc_analyzer.rules import builtin_rules

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_samples_trigger_every_rule():
    analysis = analyze(SAMPLES, ParseOptions())
    assert {alert.rule_id for alert in analysis.alerts} == {rule.id for rule in builtin_rules()}


def test_alerts_are_sorted_by_severity_then_volume():
    analysis = analyze(SAMPLES, ParseOptions())
    keys = [alert.sort_key() for alert in analysis.alerts]
    assert keys == sorted(keys)
    assert analysis.alerts[0].severity is Severity.CRITICAL


def test_min_severity_filters_lower_alerts():
    analysis = analyze(SAMPLES, ParseOptions(), min_severity=Severity.HIGH)
    assert analysis.alerts
    assert all(alert.severity.rank <= Severity.HIGH.rank for alert in analysis.alerts)


def test_summary_counts():
    analysis = analyze(SAMPLES, ParseOptions())
    summary = analysis.summary()
    assert summary["event_count"] == 53
    assert summary["file_count"] == 5
    assert summary["total_alerts"] == len(analysis.alerts)
    assert sum(summary["by_severity"].values()) == summary["total_alerts"]


def test_rule_breakdown_is_aggregated():
    analysis = analyze(SAMPLES, ParseOptions())
    rows = analysis.rule_breakdown()
    assert {row[0] for row in rows} == {alert.rule_id for alert in analysis.alerts}
    assert sum(row[4] for row in rows) == len(analysis.alerts)


def test_analysis_is_deterministic():
    first = analyze(SAMPLES, ParseOptions())
    second = analyze(SAMPLES, ParseOptions())
    assert [alert.to_dict() for alert in first.alerts] == [alert.to_dict() for alert in second.alerts]
