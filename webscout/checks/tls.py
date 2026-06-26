"""Transport security checks.

Confirms the site is reachable over HTTPS and that a plain HTTP request gets
redirected up to HTTPS rather than served in the clear. Maps to OWASP A02
Cryptographic Failures.
"""

from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from .base import BaseCheck, Finding, Severity


class TransportSecurityCheck(BaseCheck):
    name = "transport_security"
    owasp = "A02:2021 Cryptographic Failures"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(ctx.target)
        host = parsed.netloc or parsed.path

        # 1. Is HTTPS even up?
        https_resp = ctx.client.get(f"https://{host}", allow_redirects=True)
        if https_resp is None:
            findings.append(
                self.finding(
                    title="HTTPS not reachable",
                    severity=Severity.HIGH,
                    description="The site did not answer on HTTPS, so traffic may travel unencrypted.",
                    evidence=f"No response on https://{host}",
                    remediation="Serve the site over HTTPS with a valid certificate.",
                    url=ctx.target,
                )
            )
            return findings

        # 2. Does plain HTTP redirect up to HTTPS?
        http_resp = ctx.client.get(f"http://{host}", allow_redirects=False)
        if http_resp is not None:
            location = http_resp.headers.get("Location", "")
            redirects_up = http_resp.status_code in (301, 302, 307, 308) and location.startswith("https")
            if not redirects_up:
                findings.append(
                    self.finding(
                        title="HTTP not redirected to HTTPS",
                        severity=Severity.MEDIUM,
                        description="A plain HTTP request was served without forcing the user up to HTTPS.",
                        evidence=f"http://{host} returned {http_resp.status_code}, Location: {location or 'none'}",
                        remediation="Redirect all HTTP traffic to HTTPS and add a Strict-Transport-Security header.",
                        url=ctx.target,
                    )
                )
        return findings
