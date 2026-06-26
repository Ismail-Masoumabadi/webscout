"""A few light tests so the repo has a green checkmark and shows you test.

These use a tiny fake response object instead of hitting the network, which keeps
the suite fast and offline. Run with: python -m pytest
"""

from types import SimpleNamespace

from requests.structures import CaseInsensitiveDict

from webscout.checks.headers import SecurityHeadersCheck
from webscout.checks.info_disclosure import InfoDisclosureCheck
from webscout.checks.base import Severity


def _ctx(headers):
    # requests serves headers case insensitively, so mirror that here
    baseline = SimpleNamespace(headers=CaseInsensitiveDict(headers), text="", cookies=[])
    return SimpleNamespace(target="https://example.com", baseline=baseline, client=None)


def test_flags_missing_csp():
    ctx = _ctx({})  # no headers at all
    findings = SecurityHeadersCheck().run(ctx)
    titles = [f.title for f in findings]
    assert any("Content-Security-Policy" in t for t in titles)


def test_no_finding_when_headers_present():
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    findings = SecurityHeadersCheck().run(_ctx(headers))
    assert findings == []


def test_version_banner_is_low_not_info():
    ctx = _ctx({"Server": "nginx/1.18.0"})
    findings = InfoDisclosureCheck().run(ctx)
    assert findings
    assert findings[0].severity == Severity.LOW
