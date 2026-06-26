"""Core building blocks shared by every check.

A check takes a ScanContext (the target plus a ready HTTP client) and returns a
list of Findings. Keeping the contract this small means adding a new check is
just dropping one more file into this folder.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

    @property
    def rank(self) -> int:
        order = {"Info": 0, "Low": 1, "Medium": 2, "High": 3}
        return order[self.value]


@dataclass
class Finding:
    """A single thing the scanner noticed and thinks a human should look at."""

    title: str
    severity: Severity
    owasp: str          # e.g. "A05:2021 Security Misconfiguration"
    description: str
    check: str = ""     # which check produced this
    evidence: str = ""  # the raw thing we saw, so the finding is verifiable
    remediation: str = ""
    url: str = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity.value,
            "owasp": self.owasp,
            "description": self.description,
            "check": self.check,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "url": self.url,
        }


class BaseCheck:
    """Subclass this, set a name and an owasp tag, implement run()."""

    name: str = "base"
    owasp: str = ""

    def run(self, ctx) -> List[Finding]:  # noqa: ANN001 (ctx is ScanContext)
        raise NotImplementedError

    def finding(self, title: str, severity: Severity, description: str,
                evidence: str = "", remediation: str = "", url: str = "") -> Finding:
        return Finding(
            title=title,
            severity=severity,
            owasp=self.owasp,
            description=description,
            check=self.name,
            evidence=evidence,
            remediation=remediation,
            url=url,
        )
