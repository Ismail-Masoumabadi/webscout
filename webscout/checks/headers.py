"""Missing or weak HTTP security headers.

None of this is exploitation. We just read the response headers the server
already sends and flag the defensive ones that are missing. Maps to OWASP
A05 Security Misconfiguration.
"""

from __future__ import annotations

from typing import List

from .base import BaseCheck, Finding, Severity

# header -> (human name, severity if missing, one line on why it matters)
EXPECTED = {
    "content-security-policy": (
        "Content-Security-Policy",
        Severity.MEDIUM,
        "Limits where scripts and resources can load from, a strong defence against XSS.",
    ),
    "strict-transport-security": (
        "Strict-Transport-Security",
        Severity.MEDIUM,
        "Forces browsers to stick to HTTPS and resist downgrade attempts.",
    ),
    "x-frame-options": (
        "X-Frame-Options",
        Severity.LOW,
        "Stops the page being framed by another site, which blocks clickjacking.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options",
        Severity.LOW,
        "Stops browsers MIME sniffing a response into something it should not be.",
    ),
    "referrer-policy": (
        "Referrer-Policy",
        Severity.LOW,
        "Controls how much URL data leaks to other sites in the Referer header.",
    ),
    "permissions-policy": (
        "Permissions-Policy",
        Severity.INFO,
        "Switches off browser features the site does not use, shrinking the attack surface.",
    ),
}


class SecurityHeadersCheck(BaseCheck):
    name = "security_headers"
    owasp = "A05:2021 Security Misconfiguration"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        resp = ctx.baseline
        if resp is None:
            return findings

        present = {k.lower() for k in resp.headers.keys()}
        for header, (label, severity, why) in EXPECTED.items():
            if header not in present:
                findings.append(
                    self.finding(
                        title=f"Missing security header: {label}",
                        severity=severity,
                        description=why,
                        evidence=f"{label} was not present in the response headers.",
                        remediation=f"Set the {label} header on all responses.",
                        url=ctx.target,
                    )
                )
        return findings
