"""Command line entry point for webscout."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .reporter import print_console, write_html, write_json
from .scanner import Scanner
from .utils import HttpClient

BANNER = r"""
  webscout  ::  passive web recon and OWASP misconfiguration scanner
"""

CONSENT = (
    "Only scan targets you own or have written permission to test. "
    "Unauthorised scanning can be illegal. Continue? [y/N] "
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webscout",
        description="Passive web recon and OWASP misconfiguration scanner.",
    )
    p.add_argument("target", help="URL or host to scan, e.g. https://example.com")
    p.add_argument("-o", "--output", default="reports",
                   help="folder to write reports into (default: reports)")
    p.add_argument("-f", "--format", choices=["console", "json", "html", "all"],
                   default="all", help="output format (default: all)")
    p.add_argument("--timeout", type=int, default=10, help="per request timeout in seconds")
    p.add_argument("--delay", type=float, default=0.3,
                   help="polite delay between requests in seconds")
    p.add_argument("--insecure", action="store_true",
                   help="do not verify TLS certificates (use only on your own lab)")
    p.add_argument("-y", "--yes", action="store_true",
                   help="skip the authorisation prompt (you confirm you are allowed)")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    print(BANNER)

    if not args.yes:
        try:
            answer = input(CONSENT).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer not in ("y", "yes"):
            print("Aborted. No requests were sent.")
            return 1

    client = HttpClient(
        timeout=args.timeout,
        verify_tls=not args.insecure,
        delay=args.delay,
    )

    print(f"Scanning {args.target} ...")
    scanner = Scanner(args.target, client)
    result = scanner.run()

    if args.format in ("console", "all"):
        print_console(result)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = result.target.replace("https://", "").replace("http://", "").replace("/", "_").strip("_")

    if args.format in ("json", "all"):
        jpath = out_dir / f"{safe}.json"
        write_json(result, jpath)
        print(f"JSON report:  {jpath}")
    if args.format in ("html", "all"):
        hpath = out_dir / f"{safe}.html"
        write_html(result, hpath)
        print(f"HTML report:  {hpath}")

    # exit code reflects worst finding, handy for CI pipelines
    if any(f.severity.value == "High" for f in result.findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
