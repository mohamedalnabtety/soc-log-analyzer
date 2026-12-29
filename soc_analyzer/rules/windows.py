from __future__ import annotations

from typing import Sequence

from ..models import Alert, Event, Severity
from .base import Rule, followed_by, group_by, select, windows


class FailedLogonBruteForce(Rule):
    id = "SOC-WIN-001"
    title = "Failed Logon Brute Force"
    description = (
        "Multiple failed logons for the same account from a single source address "
        "inside a short window, the pattern of password guessing against a host."
    )
    severity = Severity.HIGH
    technique = "T1110.001"
    technique_name = "Brute Force: Password Guessing"
    recommendation = "Block the source address, reset the targeted account, and review nearby logons from the same host."

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        failures = select(events, "logon_failed")
        alerts: list[Alert] = []
        for (user, ip), items in group_by(failures, lambda e: (e.user, e.source_ip)).items():
            for cluster in windows(items, self.window_minutes, self.threshold):
                alerts.append(
                    self.alert(
                        cluster,
                        user=user,
                        source_ip=ip,
                        recommendation=(
                            f"{len(cluster)} failed logons for '{user}' from {ip} within "
                            f"{self.window_minutes} minutes. " + self.recommendation
                        ),
                    )
                )
        return alerts


class LogonAfterFailures(Rule):
    id = "SOC-WIN-002"
    title = "Successful Logon After Repeated Failures"
    description = (
        "A successful logon follows several failed attempts for the same account. "
        "This is either a guessed password that worked or a user who finally typed it right."
    )
    severity = Severity.HIGH
    technique = "T1078"
    technique_name = "Valid Accounts"
    recommendation = "Confirm the logon with the account owner and force a password reset if it was not them."

    def __init__(self, threshold: int = 3, window_minutes: int = 15) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        failures = select(events, "logon_failed")
        successes = select(events, "logon_success")
        alerts: list[Alert] = []
        for user, items in group_by(failures, lambda e: (e.user,)).items():
            if len(items) < self.threshold:
                continue
            candidates = [event for event in successes if event.user == user[0]]
            matched = followed_by(items, candidates, self.window_minutes)
            if matched:
                alerts.append(
                    self.alert(
                        list(items) + matched,
                        user=user[0],

                        recommendation=(
                            f"{len(items)} failures for '{user[0]}' were followed by a successful logon. "
                            + self.recommendation
                        ),
                    )
                )
        return alerts


class SecurityLogCleared(Rule):
    id = "SOC-WIN-003"
    title = "Security Log Cleared"
    description = (
        "The Windows audit log was cleared. Attackers do this to remove the record "
        "of what they did, and administrators rarely do it outside change control."
    )
    severity = Severity.CRITICAL
    technique = "T1070.001"
    technique_name = "Indicator Removal: Clear Windows Event Logs"
    recommendation = "Preserve a copy of the host logs, identify the account used, and check what ran before the clear."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        matched = select(events, "log_cleared")
        if not matched:
            return []
        return [self.alert(matched)]


class SuspiciousPowerShell(Rule):
    id = "SOC-WIN-004"
    title = "Suspicious PowerShell Execution"
    description = (
        "PowerShell was started with encoded, obfuscated or download-and-run arguments, "
        "a common way to run a payload without touching disk."
    )
    severity = Severity.HIGH
    technique = "T1059.001"
    technique_name = "Command and Scripting Interpreter: PowerShell"
    recommendation = "Capture the full command line, isolate the host, and check for the parent process that launched it."

    INDICATORS = (
        "-enc",
        "-encodedcommand",
        "frombase64string",
        "downloadstring",
        "downloadfile",
        "invoke-expression",
        " iex ",
        "-w hidden",
        "-windowstyle hidden",
        "-nop",
        "-noprofile",
        "bypass",
    )

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in events:
            haystack = f" {event.command} {event.process} {event.message} ".lower()
            if "powershell" not in haystack and "pwsh" not in haystack:
                continue
            if any(indicator in haystack for indicator in self.INDICATORS):
                alerts.append(self.alert([event]))
        return alerts


class NewUserCreated(Rule):
    id = "SOC-WIN-005"
    title = "Local User Account Created"
    description = (
        "A new user account was created on the host. Persistence often starts with "
        "an account an attacker controls."
    )
    severity = Severity.MEDIUM
    technique = "T1136.001"
    technique_name = "Create Account: Local Account"
    recommendation = "Check the creating account against change records and remove the account if it was not requested."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        return [self.alert([event]) for event in select(events, "account_created")]


class PrivilegedGroupChange(Rule):
    id = "SOC-WIN-006"
    title = "Account Added to Privileged Group"
    description = (
        "A member was added to a privileged local or domain group, which gives that "
        "account administrative rights over the host or the domain."
    )
    severity = Severity.HIGH
    technique = "T1098"
    technique_name = "Account Manipulation"
    recommendation = "Confirm the change with the administrator who made it and remove the member if it was not approved."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        return [self.alert([event]) for event in select(events, "group_member_added")]


class AccountLockout(Rule):
    id = "SOC-WIN-007"
    title = "Repeated Account Lockouts"
    description = (
        "An account was locked out repeatedly. This is either an attack against the "
        "account or a service still using an old password."
    )
    severity = Severity.MEDIUM
    technique = "T1110"
    technique_name = "Brute Force"
    recommendation = "Find the host that keeps sending the bad password and confirm the account owner is not being targeted."

    def __init__(self, threshold: int = 3, window_minutes: int = 60) -> None:
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        lockouts = select(events, "account_locked")
        alerts: list[Alert] = []
        for (user,), items in group_by(lockouts, lambda e: (e.user,)).items():
            for cluster in windows(items, self.window_minutes, self.threshold):
                alerts.append(self.alert(cluster, user=user))
        return alerts


class LateralMovement(Rule):
    id = "SOC-WIN-008"
    title = "Network Logons Across Multiple Hosts"
    description = (
        "One source address opened network logons on several hosts in a short window, "
        "the shape of an account being used to move between machines."
    )
    severity = Severity.HIGH
    technique = "T1021"
    technique_name = "Remote Services"
    recommendation = "Trace the source host, confirm the account owner, and review what ran on each destination."

    def __init__(self, host_threshold: int = 3, window_minutes: int = 30) -> None:
        self.host_threshold = host_threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        network = [
            event
            for event in select(events, "logon_success")
            if event.source_ip and event.logon_type in ("3", "10")
        ]
        alerts: list[Alert] = []
        for (ip,), items in group_by(network, lambda e: (e.source_ip,)).items():
            for cluster in windows(items, self.window_minutes, 2):
                hosts = {event.host for event in cluster if event.host}
                if len(hosts) >= self.host_threshold:
                    alerts.append(
                        self.alert(
                            cluster,
                            source_ip=ip,
                            host=", ".join(sorted(hosts)),
                            recommendation=(
                                f"Network logons from {ip} reached {len(hosts)} hosts. " + self.recommendation
                            ),
                        )
                    )
        return alerts
