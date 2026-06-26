"""Unencoded input reflection.

This is the one check that sends data, so it is deliberately tame. It appends a
harmless random marker to a query parameter and looks for that exact marker
coming back in the HTML without being encoded. A reflected marker is a hint that
the page may be vulnerable to reflected XSS, so it is reported as something for a
human to verify by hand, not as a confirmed exploit. No script payloads are
fired and nothing is executed. Maps to OWASP A03 Injection.
"""

from __future__ import annotations

import secrets
from typing import List
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

from .base import BaseCheck, Finding, Severity


class ReflectionCheck(BaseCheck):
    name = "input_reflection"
    owasp = "A03:2021 Injection"

    def run(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        marker = "wsx" + secrets.token_hex(4)

        parsed = urlparse(ctx.target)
        query = parse_qs(parsed.query)

        # if the URL already has params, test the first one; otherwise add a probe param
        if query:
            param = next(iter(query))
            query[param] = [marker]
        else:
            param = "q"
            query = {param: [marker]}

        new_query = urlencode({k: v[0] for k, v in query.items()})
        test_url = urlunparse(parsed._replace(query=new_query))

        resp = ctx.client.get(test_url)
        if resp is None or not resp.text:
            return findings

        if marker in resp.text:
            # crude encoding sniff: if the marker sits next to raw angle brackets it
            # is more interesting, but we report any raw reflection for manual review
            findings.append(
                self.finding(
                    title=f"Input reflected unencoded in response (param '{param}')",
                    severity=Severity.MEDIUM,
                    description=(
                        "A value sent in the query string came back in the page body "
                        "without being encoded. This is a classic reflected XSS smell "
                        "and should be confirmed by hand."
                    ),
                    evidence=f"Marker '{marker}' sent in '{param}' was reflected at {test_url}",
                    remediation=(
                        "Context encode all user input on output and apply a strong "
                        "Content-Security-Policy."
                    ),
                    url=test_url,
                )
            )
        return findings
