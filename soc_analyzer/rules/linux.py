from __future__ import annotations

import re
from typing import Sequence

from ..models import Alert, Event, Severity
from .base import Rule, followed_by, group_by, select, windows


class SshBruteForce(Rule):
    id = "SOC-LNX-001"
    title = "SSH Brute Force"
    description = (
        "Many failed SSH authentications from one address in a short window, which is "
        "password guessing against the SSH service."
    )
    severity = Severity.HIGH
    technique = "T1110.001"
    technique_name = "Brute Force: Password Guessing"
    recommendation = "Block the address at the firewall and check whether the targeted accounts exist on the host."

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        failures = select(events, "ssh_login_failed")
        alerts: list[Alert] = []
        for (ip,), items in group_by(failures, lambda e: (e.source_ip,)).items():
            if not ip:
                continue
            for cluster in windows(items, self.window_minutes, self.threshold):
                users = sorted({event.user for event in cluster if event.user})
                alerts.append(
                    self.alert(
                        cluster,
                        source_ip=ip,
                        user=", ".join(users[:4]),
                        recommendation=(
                            f"{len(cluster)} failed SSH logons from {ip} in "
                            f"{self.window_minutes} minutes. " + self.recommendation
                        ),
                    )
                )
        return alerts


class SshLoginAfterFailures(Rule):
    id = "SOC-LNX-002"
    title = "SSH Login After Repeated Failures"
    description = (
        "A successful SSH login follows a burst of failed attempts from the same "
        "address, so the guessing likely worked."
    )
    severity = Severity.CRITICAL
    technique = "T1078"
    technique_name = "Valid Accounts"
    recommendation = "Treat the account as compromised, rotate its credentials and keys, and review the session."

    def __init__(self, threshold: int = 5, window_minutes: int = 15) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        failures = select(events, "ssh_login_failed")
        successes = select(events, "ssh_login_success")
        alerts: list[Alert] = []
        for (ip,), items in group_by(failures, lambda e: (e.source_ip,)).items():
            if len(items) < self.threshold:
                continue
            candidates = [event for event in successes if event.source_ip == ip]
            matched = followed_by(items, candidates, self.window_minutes)
            if matched:
                accounts = sorted({event.user for event in matched})
                alerts.append(
                    self.alert(
                        list(items) + matched,
                        source_ip=ip,
                        user=", ".join(accounts),

                        recommendation=(
                            f"Login as {', '.join(accounts)} from {ip} after {len(items)} failures. "
                            + self.recommendation
                        ),
                    )
                )
        return alerts


class SudoEscalation(Rule):
    id = "SOC-LNX-003"
    title = "Privilege Escalation via Sudo"
    description = (
        "Sudo was used to open a root shell or change credentials and permissions, "
        "which is how an unprivileged account gains full control of the host."
    )
    severity = Severity.MEDIUM
    technique = "T1548.003"
    technique_name = "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"
    recommendation = "Review the command with the account owner and remove sudo rights that are not needed."

    PATTERNS = (
        re.compile(r"\bsu\s+(-\s*)?(root)?$"),
        re.compile(r"/bin/(ba)?sh\b"),
        re.compile(r"\bpasswd\b"),
        re.compile(r"\bchmod\s+[0-7]*7[0-7]*\b"),
        re.compile(r"\bchown\b"),
        re.compile(r"\busermod\b"),
        re.compile(r"\bvisudo\b"),
        re.compile(r"\btee\b.*authorized_keys"),
    )

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for (host, user), items in group_by(select(events, "sudo_command"), lambda e: (e.host, e.user)).items():
            matched = [
                event
                for event in items
                if event.extra.get("target_user", "root") == "root"
                and any(pattern.search(event.command or event.message) for pattern in self.PATTERNS)
            ]
            if matched:
                alerts.append(self.alert(matched, host=host, user=user))
        return alerts


class LinuxUserCreated(Rule):
    id = "SOC-LNX-004"
    title = "User Account Created"
    description = "A new local account was created on the host."
    severity = Severity.MEDIUM
    technique = "T1136.001"
    technique_name = "Create Account: Local Account"
    recommendation = "Confirm the account was requested and disable it if it was not."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        return [self.alert([event]) for event in select(events, "user_created")]


class LogTampering(Rule):
    id = "SOC-LNX-005"
    title = "Log Tampering"
    description = (
        "A command removed, truncated or overwrote system logs or shell history, "
        "which erases the trail of what happened on the host."
    )
    severity = Severity.HIGH
    technique = "T1070.002"
    technique_name = "Indicator Removal: Clear Linux or Mac System Logs"
    recommendation = "Preserve the remaining logs off the host and find out who ran the command."

    PATTERNS = (
        re.compile(r"\brm\s+-\w*\s*/var/log"),
        re.compile(r"\brm\s+/var/log"),
        re.compile(r"truncate\s+.*?/var/log"),
        re.compile(r">\s*/var/log/"),
        re.compile(r"\bhistory\s+-c\b"),
        re.compile(r"\bshred\b.*?(/var/log|wtmp|btmp)"),
        re.compile(r"journalctl\s+--vacuum"),
    )

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in events:
            haystack = f"{event.command} {event.message}"
            if any(pattern.search(haystack) for pattern in self.PATTERNS):
                alerts.append(self.alert([event]))
        return alerts


class CronPersistence(Rule):
    id = "SOC-LNX-006"
    title = "Cron Job Modified"
    description = (
        "A user's crontab was edited. Scheduled jobs are a common way to keep code "
        "running on a host after a reboot."
    )
    severity = Severity.MEDIUM
    technique = "T1053.003"
    technique_name = "Scheduled Task/Job: Cron"
    recommendation = "Read the current crontab entries and confirm the change with the account owner."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        return [self.alert([event]) for event in select(events, "cron_modified")]


class SshKeyAdded(Rule):
    id = "SOC-LNX-007"
    title = "SSH Authorized Keys Modified"
    description = (
        "A key was written into an SSH authorized_keys file, which grants persistent "
        "access to the account without a password."
    )
    severity = Severity.HIGH
    technique = "T1098.004"
    technique_name = "Account Manipulation: SSH Authorized Keys"
    recommendation = "Read the file, remove keys nobody recognises, and rotate the account credentials."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in events:
            haystack = f"{event.command} {event.message}".lower()
            if "authorized_keys" in haystack:
                alerts.append(self.alert([event]))
        return alerts
