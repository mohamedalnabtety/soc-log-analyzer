from __future__ import annotations

from .base import Rule
from .generic import UncommonProcessPath
from .linux import (
    CronPersistence,
    LinuxUserCreated,
    LogTampering,
    SshBruteForce,
    SshKeyAdded,
    SshLoginAfterFailures,
    SudoEscalation,
)
from .windows import (
    AccountLockout,
    FailedLogonBruteForce,
    LateralMovement,
    LogonAfterFailures,
    NewUserCreated,
    PrivilegedGroupChange,
    SecurityLogCleared,
    SuspiciousPowerShell,
)

__all__ = ["Rule", "builtin_rules"]


def builtin_rules() -> list[Rule]:
    return [
        FailedLogonBruteForce(),
        LogonAfterFailures(),
        SecurityLogCleared(),
        SuspiciousPowerShell(),
        NewUserCreated(),
        PrivilegedGroupChange(),
        AccountLockout(),
        LateralMovement(),
        SshBruteForce(),
        SshLoginAfterFailures(),
        SudoEscalation(),
        LinuxUserCreated(),
        LogTampering(),
        CronPersistence(),
        SshKeyAdded(),
        UncommonProcessPath(),
    ]
