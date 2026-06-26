# webscout

A passive web recon and OWASP misconfiguration scanner I built in Python.

I spend a lot of my lab time on the offensive side, breaking web apps in Burp and on HackTheBox. I wanted something that came at the same problems from the builder side instead. So webscout points at a target, reads what the server is actually giving away, and writes up the common OWASP issues in a clean report. No noise, no weaponised payloads, just the misconfigurations that turn up again and again in real assessments.

It is deliberately low impact. Most checks only read the response that the server already sends. The one check that sends anything fires a single harmless marker and reports back if it gets reflected, so a human can verify it by hand. Nothing is brute forced, written or deleted.

## What it checks

Every finding is mapped to an OWASP Top 10 2021 category so the output reads the way an AppSec report should.

| Check | Looks for | OWASP |
|-------|-----------|-------|
| Transport security | HTTPS reachable, HTTP forced up to HTTPS | A02 Cryptographic Failures |
| Security headers | Missing CSP, HSTS, X-Frame-Options and friends | A05 Security Misconfiguration |
| Cookie flags | Secure, HttpOnly and SameSite on cookies | A05 Security Misconfiguration |
| Info disclosure | Server and X-Powered-By version banners | A05 Security Misconfiguration |
| HTTP methods | Risky methods like TRACE, PUT, DELETE | A05 Security Misconfiguration |
| Sensitive files | Exposed .git, .env, backups and similar | A05 / A01 |
| Input reflection | Unencoded query input bounced back in the page | A03 Injection |

## Install

```bash
git clone https://github.com/ismail-masoumabadi/webscout.git
cd webscout
pip install -r requirements.txt
```

Or install it as a command:

```bash
pip install .
```

## Use

```bash
# full scan, all three report formats
python -m webscout https://example.com

# just the console summary, skip the prompt
python -m webscout example.com --format console --yes

# your own lab box with a self signed cert
python -m webscout https://10.0.0.5 --insecure --yes
```

Reports land in the `reports/` folder. The HTML one is built to be readable and tidy enough to screenshot for a writeup.

### Options

```
target            URL or host to scan
-o, --output      folder for reports (default: reports)
-f, --format      console, json, html or all (default: all)
--timeout         per request timeout in seconds (default: 10)
--delay           polite delay between requests in seconds (default: 0.3)
--insecure        skip TLS verification, lab use only
-y, --yes         skip the authorisation prompt
```

The exit code is useful in a pipeline. It returns 2 if anything High severity is found, which lets you fail a CI build on a serious misconfiguration.

## How it is built

The design goal was that adding a new check should be trivial. Each check is one small class in `webscout/checks/` that takes a `ScanContext` and returns a list of `Finding` objects. The scanner fetches one baseline response, hands it to every check, sorts the results by severity and passes them to the reporter. That is the whole loop.

```
webscout/
  cli.py            argument parsing and the run loop
  scanner.py        ScanContext, the scanner, ScanResult
  reporter.py       console, JSON and HTML output
  checks/
    base.py         Severity, Finding, BaseCheck
    headers.py      one file per check
    cookies.py
    tls.py
    info_disclosure.py
    http_methods.py
    sensitive_files.py
    reflection.py
  utils/http.py     the polite HTTP client
tests/              offline tests for the checks
```

## Tests

```bash
python -m pytest
```

The tests use a small fake response so they run offline and fast.

## A note on responsible use

This is a tool for testing things you own or have explicit written permission to test. Pointing a scanner at infrastructure you do not own can be illegal, so the tool prompts you to confirm authorisation before it sends a single request. The findings are starting points for a human, not proof of exploitation. Use it on your own lab, your own apps, or an engagement you are actually scoped for.

## Why I built it

I am moving into application security and I wanted a project that proved I understand web vulnerabilities from both ends, not just how to exploit them but how they appear in a build and how you would actually fix them. Every remediation line in the output is there because I think the fix matters as much as the finding.

Built and maintained by Ismail Masoumabadi.
