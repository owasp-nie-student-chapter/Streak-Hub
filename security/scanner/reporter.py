"""Visually polished terminal and JSON reporters for Streak-Hub scanner."""

from __future__ import annotations

import json
import os
import sys
from typing import TextIO

from .models import Finding, ScanResult, Severity


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self.bold = "\033[1m" if enabled else ""
        self.dim = "\033[2m" if enabled else ""
        self.red = "\033[31m" if enabled else ""
        self.green = "\033[32m" if enabled else ""
        self.yellow = "\033[33m" if enabled else ""
        self.blue = "\033[34m" if enabled else ""
        self.magenta = "\033[35m" if enabled else ""
        self.cyan = "\033[36m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""


def _severity_badge(sev: Severity, p: Palette) -> str:
    if sev == Severity.CRITICAL:
        return f"{p.bold}{p.red}[CRITICAL]{p.reset}"
    if sev == Severity.HIGH:
        return f"{p.bold}{p.red}[HIGH]    {p.reset}"
    if sev == Severity.MEDIUM:
        return f"{p.bold}{p.yellow}[MEDIUM]  {p.reset}"
    return f"{p.bold}{p.cyan}[LOW]     {p.reset}"


def render_terminal_report(
    result: ScanResult,
    stream: TextIO | None = None,
    use_color: bool | None = None,
) -> None:
    out = stream or sys.stderr
    if use_color is None:
        use_color = (not os.environ.get("NO_COLOR")) and hasattr(out, "isatty") and out.isatty()
    p = Palette(use_color)

    border = "─" * 64
    out.write(f"\n{p.bold}{p.cyan}┌{border}┐{p.reset}\n")
    out.write(f"{p.bold}{p.cyan}│{p.reset}  {p.bold}Streak-Hub Security & PolinRider Scanner{p.reset}")
    pad = 64 - 2 - len("Streak-Hub Security & PolinRider Scanner")
    out.write(" " * max(0, pad) + f"{p.bold}{p.cyan}│{p.reset}\n")
    meta = f"Mode: {result.mode} | IOC: {result.ioc_version} | YARA: {result.yara_status}"
    out.write(f"{p.bold}{p.cyan}│{p.reset}  {p.dim}{meta}{p.reset}")
    pad2 = 64 - 2 - len(meta)
    out.write(" " * max(0, pad2) + f"{p.bold}{p.cyan}│{p.reset}\n")
    out.write(f"{p.bold}{p.cyan}└{border}┘{p.reset}\n")

    if result.errors:
        for err in result.errors:
            out.write(f"  {p.bold}{p.red}[ERROR]{p.reset} {err}\n")
        out.write("\n")

    # Sort findings by severity descending, then file
    ordered: list[Finding] = sorted(
        result.findings,
        key=lambda f: (-int(f.severity), f.file, f.line or 0),
    )
    for finding in ordered:
        badge = _severity_badge(finding.severity, p)
        loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
        out.write(f"  {badge} {p.bold}{finding.category}{p.reset} {p.dim}({finding.rule_id}){p.reset}\n")
        out.write(f"             {p.dim}File:{p.reset} {loc}\n")
        out.write(f"             {p.dim}Note:{p.reset} {finding.message}\n")
        if finding.evidence:
            out.write(f"             {p.dim}Ref :{p.reset} {finding.evidence}\n")
        out.write(f"             {p.dim}Fix :{p.reset} {finding.hint}\n\n")

    counts = result.counts_by_severity()
    out.write(f"{p.dim}{border}{p.reset}\n")
    out.write(
        f"  {p.bold}Scanned:{p.reset} {result.scanned_files}   "
        f"{p.red}{p.bold}CRIT:{p.reset} {counts['CRITICAL']}   "
        f"{p.red}{p.bold}HIGH:{p.reset} {counts['HIGH']}   "
        f"{p.yellow}{p.bold}MED:{p.reset} {counts['MEDIUM']}   "
        f"{p.cyan}{p.bold}LOW:{p.reset} {counts['LOW']}\n"
    )
    if result.blocked:
        out.write(f"\n  {p.bold}{p.red}✘ COMMIT/SCAN BLOCKED{p.reset} — {result.block_reason}\n")
    elif counts["MEDIUM"] > 0 or counts["LOW"] > 0:
        out.write(f"\n  {p.bold}{p.yellow}▲ PASSED WITH REVIEW ITEMS{p.reset} — Check MEDIUM/LOW findings above.\n")
    else:
        out.write(f"\n  {p.bold}{p.green}✔ SECURITY CHECK PASSED{p.reset} — No issues detected.\n")
    out.write(f"{p.dim}{border}{p.reset}\n\n")


def render_json_report(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)
