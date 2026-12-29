from __future__ import annotations

import re
from typing import Sequence

from ..models import Alert, Event, Severity
from .base import Rule, group_by

_TEMP_PATTERNS = (
    re.compile(r"\\temp\\", re.IGNORECASE),
    re.compile(r"\\appdata\\local\\temp\\", re.IGNORECASE),
    re.compile(r"\\users\\public\\", re.IGNORECASE),
    re.compile(r"\\programdata\\", re.IGNORECASE),
    re.compile(r"\\windows\\tasks\\", re.IGNORECASE),
    re.compile(r"^/tmp/"),
    re.compile(r"^/var/tmp/"),
    re.compile(r"^/dev/shm/"),
    re.compile(r"/\.cache/"),
    re.compile(r"/\.local/share/"),
)


class UncommonProcessPath(Rule):
    id = "SOC-GEN-001"
    title = "Process Executed From Uncommon Path"
    description = (
        "A process started from a temporary, public or hidden directory. Legitimate "
        "software rarely runs from these locations, and malware often does."
    )
    severity = Severity.MEDIUM
    technique = "T1036"
    technique_name = "Masquerading"
    recommendation = "Check the file hash and signature, and confirm the parent process that created it."

    def evaluate(self, events: Sequence[Event]) -> list[Alert]:
        hits = []
        for event in events:
            if event.action != "process_start":
                continue
            location = event.path or event.process
            if location and any(pattern.search(location) for pattern in _TEMP_PATTERNS):
                hits.append(event)

        alerts: list[Alert] = []
        for (host, user), items in group_by(hits, lambda e: (e.host, e.user)).items():
            alerts.append(self.alert(items, host=host, user=user))
        return alerts
