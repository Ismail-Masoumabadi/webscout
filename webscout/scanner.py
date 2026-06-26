"""The scanner ties a target to a set of checks and runs them.

It fetches one baseline response up front and hands it to every check through the
ScanContext, so checks that only need to read headers do not each make their own
request.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Type

from .checks import ALL_CHECKS, BaseCheck, Finding
from .utils import HttpClient


@dataclass
class ScanContext:
    target: str
    client: HttpClient
    baseline: Optional[object] = None  # a requests.Response, fetched by the scanner


@dataclass
class ScanResult:
    target: str
    findings: List[Finding] = field(default_factory=list)
    reachable: bool = True

    @property
    def counts(self) -> dict:
        out = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.findings:
            out[f.severity.value] += 1
        return out


class Scanner:
    def __init__(self, target: str, client: HttpClient,
                 checks: Optional[List[Type[BaseCheck]]] = None) -> None:
        self.target = self._normalise(target)
        self.client = client
        self.checks = checks if checks is not None else ALL_CHECKS

    @staticmethod
    def _normalise(target: str) -> str:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        return target

    def run(self) -> ScanResult:
        result = ScanResult(target=self.target)

        baseline = self.client.get(self.target)
        if baseline is None:
            result.reachable = False
            return result

        ctx = ScanContext(target=self.target, client=self.client, baseline=baseline)

        for check_cls in self.checks:
            check = check_cls()
            try:
                result.findings.extend(check.run(ctx))
            except Exception as exc:  # one broken check should not kill the scan
                print(f"  [!] check '{check.name}' errored: {exc}")

        result.findings.sort(key=lambda f: f.severity.rank, reverse=True)
        return result
