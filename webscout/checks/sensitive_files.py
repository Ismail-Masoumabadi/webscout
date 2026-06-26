"""Exposed sensitive files and folders.

Politely requests a short list of paths that should never be public, like a
committed .env or an exposed .git folder, and reports the ones that come back
with a real hit. This is a GET of a known path, nothing is written, deleted or
brute forced. Maps to OWASP A05 and A01.
"""

from __future__ import annotations

from typing import List
from urllib.parse import urljoin

from .base import BaseCheck, Finding, Severity

# path -> (severity, why it matters, a string that should appear if it is the real thing)
PATHS = {
    "/.git/config": (Severity.HIGH, "Exposed git config can lead to full source disclosure.", "[core]"),
    "/.env": (Severity.HIGH, "Environment files usually hold secrets and database credentials.", "="),
    "/.DS_Store": (Severity.LOW, "Can leak the directory layout of the site.", ""),
    "/backup.zip": (Severity.MEDIUM, "Public backups can expose source and data.", ""),
    "/robots.txt": (Severity.INFO, "Not a vuln, but often lists paths worth a closer look.", ""),
    "/.well-known/security.txt": (Severity.INFO, "Good practice file, reported for completeness.", ""),
}


class SensitiveFilesCheck(BaseCheck):
    name = "sensitive_files"
    owasp = "A05:2021 Security Misconfiguration"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        base = ctx.target if ctx.target.endswith("/") else ctx.target + "/"

        for path, (severity, why, signature) in PATHS.items():
            url = urljoin(base, path.lstrip("/"))
            resp = ctx.client.get(url, allow_redirects=False)
            if resp is None or resp.status_code != 200:
                continue
            body = resp.text[:2000] if resp.text else ""
            # if we expect a signature, only flag when we actually see it,
            # which avoids false positives from catch all 200 pages
            if signature and signature not in body:
                continue
            findings.append(
                self.finding(
                    title=f"Accessible sensitive path: {path}",
                    severity=severity,
                    description=why,
                    evidence=f"GET {url} returned 200 ({len(body)} bytes sampled).",
                    remediation="Remove the file from the web root or block access to it.",
                    url=url,
                )
            )
        return findings
