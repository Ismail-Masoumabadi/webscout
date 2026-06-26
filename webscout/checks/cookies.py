"""Cookie security flags.

Reads the Set-Cookie headers the server hands back and checks each cookie for the
Secure, HttpOnly and SameSite flags. Read only, nothing is sent or tampered with.
Maps to OWASP A05 Security Misconfiguration.
"""

from __future__ import annotations

from typing import List

from .base import BaseCheck, Finding, Severity


class CookieFlagsCheck(BaseCheck):
    name = "cookie_flags"
    owasp = "A05:2021 Security Misconfiguration"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        resp = ctx.baseline
        if resp is None:
            return findings

        # requests folds repeated Set-Cookie headers, so go to the raw cookiejar
        for cookie in resp.cookies:
            name = cookie.name
            missing = []
            if not cookie.secure:
                missing.append("Secure")
            # HttpOnly and SameSite live in the rest dict
            rest = {k.lower(): v for k, v in (cookie._rest or {}).items()}
            if "httponly" not in rest:
                missing.append("HttpOnly")
            if "samesite" not in rest:
                missing.append("SameSite")

            if missing:
                findings.append(
                    self.finding(
                        title=f"Cookie '{name}' missing flags: {', '.join(missing)}",
                        severity=Severity.MEDIUM if "HttpOnly" in missing else Severity.LOW,
                        description=(
                            "Session and auth cookies without these flags are easier to "
                            "steal through script access or to leak over plain HTTP."
                        ),
                        evidence=f"Cookie '{name}' is missing: {', '.join(missing)}.",
                        remediation=(
                            "Set Secure, HttpOnly and an explicit SameSite value on "
                            "session cookies."
                        ),
                        url=ctx.target,
                    )
                )
        return findings
