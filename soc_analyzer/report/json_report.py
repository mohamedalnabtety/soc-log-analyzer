from __future__ import annotations

from .. import __version__
from ..engine import Analysis


def render_json(analysis: Analysis) -> dict:
    start, end = analysis.time_range
    return {
        "tool": "soc-log-analyzer",
        "version": __version__,
        "generated_at": analysis.generated_at.isoformat(),
        "source": analysis.source,
        "files": analysis.files,
        "window": {
            "first_event": start.isoformat() if start else None,
            "last_event": end.isoformat() if end else None,
        },
        "summary": analysis.summary(),
        "rules_fired": [
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "technique": technique,
                "alerts": count,
            }
            for rule_id, title, severity, technique, count in analysis.rule_breakdown()
        ],
        "alerts": [alert.to_dict() for alert in analysis.alerts],
    }
