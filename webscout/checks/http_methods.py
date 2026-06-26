"""Risky HTTP methods.

Sends a single OPTIONS request and reads the Allow header. Flags methods like
TRACE, PUT and DELETE that are rarely meant to be public. The check never
actually calls those methods, it only reports that the server says they are
allowed. Maps to OWASP A05 Security Misconfiguration.
"""

from __future__ import annotations

from typing import List

from .base import BaseCheck, Finding, Severity

RISKY = {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}


class HttpMethodsCheck(BaseCheck):
    name = "http_methods"
    owasp = "A05:2021 Security Misconfiguration"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        resp = ctx.client.options(ctx.target)
        if resp is None:
            return findings

        allow = resp.headers.get("Allow", "")
        if not allow:
            return findings

        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        risky_found = sorted(methods & RISKY)
        if risky_found:
            findings.append(
                self.finding(
                    title=f"Server advertises risky methods: {', '.join(risky_found)}",
                    severity=Severity.LOW,
                    description=(
                        "These methods are rarely needed by a normal web app and can "
                        "enable cross site tracing or unwanted writes if left enabled."
                    ),
                    evidence=f"Allow: {allow}",
                    remediation="Disable any HTTP methods the application does not need.",
                    url=ctx.target,
                )
            )
        return findings
