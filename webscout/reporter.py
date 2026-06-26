"""Turns a ScanResult into something readable.

Three formats: a coloured console summary, a JSON file for tooling, and a
self contained HTML report that looks tidy enough to screenshot for a writeup.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from pathlib import Path

from .scanner import ScanResult

COLOURS = {
    "High": "\033[91m",
    "Medium": "\033[93m",
    "Low": "\033[96m",
    "Info": "\033[90m",
    "reset": "\033[0m",
    "bold": "\033[1m",
}

HTML_COLOURS = {
    "High": "#e5484d",
    "Medium": "#f5a623",
    "Low": "#3aa6ff",
    "Info": "#8b949e",
}


def print_console(result: ScanResult) -> None:
    c = COLOURS
    print(f"\n{c['bold']}webscout report for {result.target}{c['reset']}")
    if not result.reachable:
        print(f"{c['High']}Target was not reachable. Nothing to report.{c['reset']}")
        return

    counts = result.counts
    summary = "  ".join(
        f"{c[sev]}{sev}: {counts[sev]}{c['reset']}" for sev in ["High", "Medium", "Low", "Info"]
    )
    print(summary + "\n")

    if not result.findings:
        print("No findings. Either it is locked down well or there is nothing to see here.\n")
        return

    for f in result.findings:
        col = c[f.severity.value]
        print(f"{col}[{f.severity.value}]{c['reset']} {c['bold']}{f.title}{c['reset']}")
        print(f"      OWASP: {f.owasp}")
        print(f"      {f.description}")
        if f.evidence:
            print(f"      Evidence: {f.evidence}")
        if f.remediation:
            print(f"      Fix: {f.remediation}")
        print()


def write_json(result: ScanResult, path: Path) -> None:
    payload = {
        "target": result.target,
        "generated": _dt.datetime.now().isoformat(timespec="seconds"),
        "reachable": result.reachable,
        "summary": result.counts,
        "findings": [f.to_dict() for f in result.findings],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_html(result: ScanResult, path: Path) -> None:
    counts = result.counts
    rows = []
    for f in result.findings:
        colour = HTML_COLOURS[f.severity.value]
        rows.append(f"""
        <div class="finding">
          <div class="sev" style="background:{colour}">{f.severity.value}</div>
          <div class="body">
            <h3>{html.escape(f.title)}</h3>
            <p class="owasp">{html.escape(f.owasp)}</p>
            <p>{html.escape(f.description)}</p>
            {f'<p class="evidence"><strong>Evidence:</strong> {html.escape(f.evidence)}</p>' if f.evidence else ''}
            {f'<p class="fix"><strong>Fix:</strong> {html.escape(f.remediation)}</p>' if f.remediation else ''}
          </div>
        </div>""")

    chips = "".join(
        f'<span class="chip" style="border-color:{HTML_COLOURS[s]};color:{HTML_COLOURS[s]}">{s}: {counts[s]}</span>'
        for s in ["High", "Medium", "Low", "Info"]
    )

    generated = _dt.datetime.now().strftime("%d %b %Y, %H:%M")
    body = "".join(rows) or "<p class='none'>No findings recorded.</p>"

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>webscout report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: ui-monospace, "SF Mono", Menlo, monospace; background:#0d1117; color:#e6edf3; margin:0; padding:40px; }}
  .wrap {{ max-width: 880px; margin: 0 auto; }}
  h1 {{ font-size: 22px; margin:0 0 4px; }}
  .target {{ color:#58a6ff; word-break: break-all; }}
  .meta {{ color:#8b949e; font-size:13px; margin-bottom:24px; }}
  .chips {{ display:flex; gap:10px; margin-bottom:28px; flex-wrap:wrap; }}
  .chip {{ border:1px solid; border-radius:20px; padding:4px 14px; font-size:13px; }}
  .finding {{ display:flex; gap:14px; background:#161b22; border:1px solid #21262d; border-radius:10px; padding:16px; margin-bottom:14px; }}
  .sev {{ color:#0d1117; font-weight:700; font-size:11px; padding:3px 8px; border-radius:6px; height:fit-content; letter-spacing:.5px; }}
  .body h3 {{ margin:0 0 6px; font-size:15px; }}
  .body p {{ margin:4px 0; font-size:13px; line-height:1.5; color:#c9d1d9; }}
  .owasp {{ color:#8b949e !important; font-size:12px !important; }}
  .evidence {{ background:#0d1117; padding:8px 10px; border-radius:6px; border:1px solid #21262d; word-break:break-all; }}
  .fix {{ color:#7ee787 !important; }}
  .none {{ color:#8b949e; }}
  footer {{ margin-top:30px; color:#8b949e; font-size:12px; }}
</style></head>
<body><div class="wrap">
  <h1>webscout report</h1>
  <p class="target">{html.escape(result.target)}</p>
  <p class="meta">Generated {generated}. Passive and low impact checks only.</p>
  <div class="chips">{chips}</div>
  {body}
  <footer>webscout. Authorised testing only. Findings are starting points, not proof of exploitation.</footer>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
