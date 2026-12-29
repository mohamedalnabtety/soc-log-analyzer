from __future__ import annotations

from html import escape

from .. import __version__
from ..engine import Analysis
from ..models import Severity
from ..timeutil import format_utc

STYLE = """
:root {
  --ink: #1b1f24;
  --muted: #667085;
  --line: #e3e6ea;
  --panel: #ffffff;
  --bg: #f6f7f9;
  --critical-bg: #fbe9e7;
  --critical-ink: #8f1d16;
  --high-bg: #fdf0e2;
  --high-ink: #9a4b00;
  --medium-bg: #fbf3d9;
  --medium-ink: #7a5600;
  --low-bg: #e9f0fb;
  --low-ink: #1f4f9c;
  --info-bg: #eef0f3;
  --info-ink: #4b5563;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
.wrap { max-width: 1060px; margin: 0 auto; padding: 44px 28px 72px; }
header.page { border-bottom: 1px solid var(--line); padding-bottom: 20px; margin-bottom: 28px; }
h1 { font-size: 25px; font-weight: 600; margin: 0 0 8px; letter-spacing: -0.01em; }
.sub { color: var(--muted); font-size: 14px; margin: 0; }
.sub code { background: #eceef1; padding: 1px 6px; border-radius: 4px; font-size: 13px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 26px 0 34px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 22px; font-weight: 600; display: block; line-height: 1.2; }
.card .k { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }
h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 600; margin: 38px 0 14px; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; font-size: 14px; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: #fafbfc; color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
tr:last-child td { border-bottom: 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
td.rule { white-space: nowrap; width: 1%; }
td.count { text-align: right; width: 1%; }
.sev { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; }
.sev-critical { background: var(--critical-bg); color: var(--critical-ink); }
.sev-high { background: var(--high-bg); color: var(--high-ink); }
.sev-medium { background: var(--medium-bg); color: var(--medium-ink); }
.sev-low { background: var(--low-bg); color: var(--low-ink); }
.sev-info { background: var(--info-bg); color: var(--info-ink); }
.alert { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin-bottom: 14px; }
.alert .top { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.alert h3 { font-size: 16px; font-weight: 600; margin: 0; }
.alert .rid { margin-left: auto; color: var(--muted); font-size: 12px; }
.meta { display: flex; flex-wrap: wrap; gap: 6px 26px; margin: 12px 0 4px; font-size: 13px; color: var(--muted); }
.meta b { color: var(--ink); font-weight: 500; }
.alert p { margin: 10px 0 0; font-size: 14px; }
.rec { color: #334155; background: #f8fafc; border-left: 3px solid #cbd5e1; padding: 9px 12px; border-radius: 0 6px 6px 0; margin-top: 12px; font-size: 13.5px; }
details { margin-top: 12px; }
summary { cursor: pointer; color: var(--muted); font-size: 13px; }
pre { background: #f8f9fb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12.5px; line-height: 1.6; margin: 10px 0 0; }
.empty { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 28px; text-align: center; color: var(--muted); }
footer { margin-top: 44px; padding-top: 16px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12.5px; }
"""


def render_html(analysis: Analysis) -> str:
    counts = analysis.severity_counts()
    start, end = analysis.time_range
    cards = [
        ("alerts", len(analysis.alerts)),
        ("events parsed", len(analysis.events)),
        ("files", len(analysis.files)),
        ("critical", counts[Severity.CRITICAL.value]),
        ("high", counts[Severity.HIGH.value]),
        ("medium", counts[Severity.MEDIUM.value]),
    ]
    card_html = "".join(
        f'<div class="card"><span class="n">{value}</span><span class="k">{escape(key)}</span></div>'
        for key, value in cards
    )

    rows = "".join(
        "<tr>"
        f'<td class="mono rule">{escape(rule_id)}</td>'
        f"<td>{escape(title)}</td>"
        f'<td><span class="sev sev-{escape(severity)}">{escape(severity)}</span></td>'
        f'<td class="mono">{escape(technique)}</td>'
        f'<td class="count">{count}</td>'
        "</tr>"
        for rule_id, title, severity, technique, count in analysis.rule_breakdown()
    )
    rules_table = (
        "<table><thead><tr><th>Rule</th><th>Detection</th><th>Severity</th>"
        "<th>MITRE ATT&amp;CK</th><th>Alerts</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        if rows
        else '<div class="empty">No rules fired on these logs.</div>'
    )

    alerts_html = "".join(_alert_block(alert) for alert in analysis.alerts)
    if not alerts_html:
        alerts_html = '<div class="empty">No detections in the supplied logs.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Log Analysis Report</title>
<style>{STYLE}</style>
</head>
<body>
<div class="wrap">
  <header class="page">
    <h1>SOC Log Analysis Report</h1>
    <p class="sub">Source <code>{escape(analysis.source)}</code> &middot; {len(analysis.files)} file(s) &middot;
    log window {escape(format_utc(start))} to {escape(format_utc(end))} &middot;
    generated {escape(format_utc(analysis.generated_at))}</p>
  </header>

  <section class="cards">{card_html}</section>

  <h2>Detections by rule</h2>
  {rules_table}

  <h2>Alerts</h2>
  {alerts_html}

  <footer>Generated by soc-log-analyzer {escape(__version__)}. Every value below is taken from the analyzed
  log files; log content is treated as data and rendered as text.</footer>
</div>
</body>
</html>
"""


def _alert_block(alert) -> str:
    meta_bits = []
    if alert.host:
        meta_bits.append(f"<span>host <b>{escape(alert.host)}</b></span>")
    if alert.user:
        meta_bits.append(f"<span>account <b>{escape(alert.user)}</b></span>")
    if alert.source_ip:
        meta_bits.append(f"<span>source <b>{escape(alert.source_ip)}</b></span>")
    meta_bits.append(f"<span>events <b>{alert.count}</b></span>")
    meta_bits.append(f"<span>first <b>{escape(format_utc(alert.first_seen))}</b></span>")
    if alert.last_seen and alert.last_seen != alert.first_seen:
        meta_bits.append(f"<span>last <b>{escape(format_utc(alert.last_seen))}</b></span>")

    evidence = "\n".join(alert.evidence)
    recommendation = (
        f'<div class="rec">{escape(alert.recommendation)}</div>' if alert.recommendation else ""
    )
    return f"""  <article class="alert">
    <div class="top">
      <span class="sev sev-{escape(alert.severity.value)}">{escape(alert.severity.value)}</span>
      <h3>{escape(alert.title)}</h3>
      <span class="rid mono">{escape(alert.rule_id)} &middot; {escape(alert.technique)}</span>
    </div>
    <div class="meta">{''.join(meta_bits)}</div>
    <p>{escape(alert.description)}</p>
    {recommendation}
    <details><summary>Evidence ({len(alert.evidence)} of {alert.count} events)</summary>
      <pre>{escape(evidence)}</pre>
    </details>
  </article>
"""
