"""Information disclosure through response headers.

Servers that announce their exact product and version in Server or X-Powered-By
hand an attacker a free shortlist of known CVEs to try. Read only.
Maps to OWASP A05 Security Misconfiguration.
"""

from __future__ import annotations

import re
from typing import List

from .base import BaseCheck, Finding, Severity

VERSIONY = re.compile(r"\d+\.\d+")

LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]


class InfoDisclosureCheck(BaseCheck):
    name = "info_disclosure"
    owasp = "A05:2021 Security Misconfiguration"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        resp = ctx.baseline
        if resp is None:
            return findings

        for header in LEAKY_HEADERS:
            value = resp.headers.get(header)
            if not value:
                continue
            has_version = bool(VERSIONY.search(value))
            findings.append(
                self.finding(
                    title=f"Technology disclosed in '{header}' header",
                    severity=Severity.LOW if has_version else Severity.INFO,
                    description=(
                        "The response advertises backend technology. A version number "
                        "lets an attacker map straight to known CVEs."
                    ),
                    evidence=f"{header}: {value}",
                    remediation="Strip or generalise version banners on outbound responses.",
                    url=ctx.target,
                )
            )
        return findings
