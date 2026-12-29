# SOC Log Analyzer

A Python tool for the first pass of a SOC shift: point it at a folder of Windows, Linux or CSV logs, and it returns the alerts worth reading first, sorted by severity, each one mapped to a MITRE ATT&CK technique.

```
$ soc-analyzer analyze samples/
```

![Terminal output](screenshots/terminal.png)

The same run as an HTML report, with evidence and response steps per alert:

![HTML report](screenshots/report.png)

## Why

Most starter projects read one log format and print lines that matched a regex. That is not what a detection pipeline looks like. This one has the three parts an analyst actually works with: parsers that normalize different sources into one event shape, rules that carry an id, a severity and an ATT&CK technique, and a report that an on-call engineer can read at 3am.

The sample logs in `samples/` are a small incident: password guessing against a domain controller, a stolen service account moving between hosts, an encoded PowerShell payload, a cleared Windows log, an SSH brute force that succeeded, a sudo root shell, an added SSH key and a deleted auth log. All 16 rules fire on them.

## Quickstart

```bash
git clone https://github.com/mohamedalnabtety/soc-log-analyzer.git
cd soc-log-analyzer
pip install -e .
```

Then run it on the bundled samples:

```bash
soc-analyzer analyze samples/ --format html
```

No dependencies outside the standard library. Python 3.10 or newer.

## Usage

```
soc-analyzer analyze <path> [--format text|html|json] [--output FILE]
                            [--min-severity info|low|medium|high|critical]
                            [--max-file-mb N] [--year YYYY] [--color auto|always|never]
soc-analyzer rules [--format table|json]
```

`<path>` is a file or a directory. A directory is walked recursively and each file is parsed with the format it looks like, so a mixed folder works in one pass.

| Flag | Meaning |
| --- | --- |
| `--format` | `text` prints to the terminal, `html` and `json` write a report file |
| `--output` | Report path. Defaults to `<name>-report.html` or `<name>-report.json` next to the input |
| `--min-severity` | Drop alerts below this level, useful when a queue is noisy |
| `--max-file-mb` | Files above this size are refused instead of loaded (default 100) |
| `--year` | Year to assume for syslog lines, which carry no year |

### Text output

```
soc-log-analyzer   2026-12-29 22:03:52Z

  source     samples
  files      5
  events     53
  window     2026-12-20 02:05:00Z to 2026-12-20 04:15:02Z

  19 alerts   2 critical   8 high   9 medium

CRITICAL  SOC-LNX-002  SSH Login After Repeated Failures                     T1078
          web01 | deploy | 203.0.113.44                                 7 events   2026-12-20 02:33:10Z to 02:34:07Z

HIGH      SOC-WIN-001  Failed Logon Brute Force                              T1110.001
          DC01.corp.local | administrator | 10.10.4.51                 6 events   2026-12-20 02:11:03Z to 02:13:28Z
```

### JSON output

```json
{
  "tool": "soc-log-analyzer",
  "version": "1.0.0",
  "summary": { "total_alerts": 19, "by_severity": { "critical": 2, "high": 8, "medium": 9 } },
  "alerts": [
    {
      "rule_id": "SOC-LNX-002",
      "title": "SSH Login After Repeated Failures",
      "severity": "critical",
      "mitre_technique": "T1078",
      "mitre_technique_name": "Valid Accounts",
      "host": "web01",
      "source_ip": "203.0.113.44",
      "first_seen": "2026-12-20T02:33:10+00:00",
      "last_seen": "2026-12-20T02:34:07+00:00",
      "event_count": 7,
      "evidence": ["..."],
      "recommendation": "Treat the account as compromised, rotate its credentials and keys, and review the session."
    }
  ]
}
```

## Detection rules

| Rule | Detection | Severity | ATT&CK | Fires on |
| --- | --- | --- | --- | --- |
| SOC-WIN-001 | Failed Logon Brute Force | high | T1110.001 Password Guessing | 5 failed logons for one account from one address in 10 minutes |
| SOC-WIN-002 | Successful Logon After Repeated Failures | high | T1078 Valid Accounts | A successful logon within 15 minutes of 3 or more failures |
| SOC-WIN-003 | Security Log Cleared | critical | T1070.001 Clear Windows Event Logs | Event 1102 or 104 |
| SOC-WIN-004 | Suspicious PowerShell Execution | high | T1059.001 PowerShell | Encoded, hidden, download-and-run or bypass arguments |
| SOC-WIN-005 | Local User Account Created | medium | T1136.001 Create Local Account | Event 4720 |
| SOC-WIN-006 | Account Added to Privileged Group | high | T1098 Account Manipulation | Event 4728, 4732 or 4756 |
| SOC-WIN-007 | Repeated Account Lockouts | medium | T1110 Brute Force | 3 lockouts of one account in an hour |
| SOC-WIN-008 | Network Logons Across Multiple Hosts | high | T1021 Remote Services | Type 3 or 10 logons from one address to 3 or more hosts in 30 minutes |
| SOC-LNX-001 | SSH Brute Force | high | T1110.001 Password Guessing | 5 failed SSH logons from one address in 10 minutes |
| SOC-LNX-002 | SSH Login After Repeated Failures | critical | T1078 Valid Accounts | A successful SSH login from the same address within 15 minutes |
| SOC-LNX-003 | Privilege Escalation via Sudo | medium | T1548.003 Sudo | Sudo to root that opens a shell or changes credentials, permissions or keys |
| SOC-LNX-004 | User Account Created | medium | T1136.001 Create Local Account | `useradd` of a new account |
| SOC-LNX-005 | Log Tampering | high | T1070.002 Clear Linux Logs | Deleting, truncating or overwriting `/var/log`, or clearing history |
| SOC-LNX-006 | Cron Job Modified | medium | T1053.003 Cron | Crontab edited |
| SOC-LNX-007 | SSH Authorized Keys Modified | high | T1098.004 SSH Authorized Keys | A command writing to `authorized_keys` |
| SOC-GEN-001 | Process Executed From Uncommon Path | medium | T1036 Masquerading | Process started from temp, public, ProgramData or hidden directories |

Thresholds are constructor arguments, so a rule can be tuned per environment:

```python
FailedLogonBruteForce(threshold=10, window_minutes=5)
```

## Supported inputs

| Format | Example | Notes |
| --- | --- | --- |
| Windows Event Log, JSON | `Get-WinEvent ... \| ConvertTo-Json` | A top level array or one JSON object per line. Reads `EventData`, or flat fields |
| Windows Event Log, XML | `wevtutil epl Security security.evtx.xml` | Namespaced or plain XML, streamed element by element |
| Linux auth log | `/var/log/auth.log` | SSH authentication, sudo, useradd, crontab |
| Syslog | `/var/log/syslog`, `/var/log/messages` | Generic lines kept as events, known programs classified |
| CSV | SIEM or EDR exports | Header names are matched against common aliases (`time`, `hostname`, `src_ip`, `activity`, `image`, ...) |

Format detection uses the extension first and the file contents second, so `.log` files are told apart by what is in them.

## Adding a rule

```python
from soc_analyzer.models import Severity
from soc_analyzer.rules.base import Rule, select

class Kerberoasting(Rule):
    id = "SOC-WIN-009"
    title = "Kerberoasting"
    description = "RC4 service ticket requests for accounts that should never ask for one."
    severity = Severity.HIGH
    technique = "T1558.003"
    technique_name = "Steal or Forge Kerberos Tickets: Kerberoasting"
    recommendation = "Rotate the service account password and check where the request came from."

    def evaluate(self, events):
        return [self.alert([event]) for event in select(events, "ticket_requested")]
```

Add it to `builtin_rules()` in `soc_analyzer/rules/__init__.py` and it shows up in the report and in `soc-analyzer rules`.

## Design notes

- **One event shape.** Every parser produces `Event` with a normalized action (`logon_failed`, `process_start`, `sudo_command`, ...), so a rule does not care whether the log came from Windows, Linux or a CSV export.
- **Rules are objects, not config.** They receive the event list, use the shared helpers (`select`, `group_by`, `windows`, `followed_by`) for time window logic, and return alerts. No rule keeps state between runs.
- **Parsers stream.** Text logs are read line by line and XML is parsed with `iterparse`, so memory stays flat on large files. JSON arrays are loaded whole, which is why there is a size cap.
- **Reports are static.** The HTML report is one self-contained file with inline CSS and no JavaScript, so it opens offline and can be attached to a ticket.

## Security notes

The tool reads attacker-controlled data, so the input path is treated as hostile:

- No `eval`, no `exec`, no `subprocess`, no shell. Log content is never executed or interpreted as code.
- Every value in the HTML report goes through `html.escape`, including evidence lines taken from the logs.
- XML with a `DOCTYPE` or `ENTITY` declaration is rejected before parsing, which blocks entity expansion and external entity tricks.
- File size is capped (`--max-file-mb`), CSV fields are capped, and only regular files are opened.
- Paths come from the command line, not from log content, so a log line cannot make the tool read another file.
- No credentials, tokens or network calls anywhere in the code.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest
```

56 tests cover each parser (including malformed input and the XML entity rejection), every rule (fires at the threshold, stays quiet below it), the engine (sorting, filtering, determinism) and the reports (escaping, JSON shape, CLI exit codes).

## Project layout

```
soc_analyzer/
  parsers/      windows_json, windows_xml, auth_log, syslog, csv_events
  rules/        windows, linux, generic rules and the time window helpers
  report/       console, html and json renderers
  engine.py     parse, evaluate, sort
  cli.py        argument parsing and output routing
samples/        five log files that trigger every rule
tests/          pytest suite
```

## License

MIT
