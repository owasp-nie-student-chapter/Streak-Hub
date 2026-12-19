"""Rich, aligned terminal UI and JSON reporters for Streak-Hub scanner."""

from __future__ import annotations

import json
import os
import sys
import textwrap
from typing import TextIO

from .models import Finding, ScanResult, Severity

BOX_WIDTH = 74


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self.bold = "\033[1m" if enabled else ""
        self.dim = "\033[2m" if enabled else ""
        self.red = "\033[38;5;203m" if enabled else ""
        self.red_bg = "\033[48;5;52m\033[38;5;217m" if enabled else ""
        self.orange = "\033[38;5;214m" if enabled else ""
        self.yellow = "\033[38;5;221m" if enabled else ""
        self.green = "\033[38;5;114m" if enabled else ""
        self.cyan = "\033[38;5;80m" if enabled else ""
        self.blue = "\033[38;5;75m" if enabled else ""
        self.gray = "\033[38;5;244m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""


def _pad_line(plain: str, styled: str, width: int = BOX_WIDTH) -> str:
    extra = max(0, width - len(plain))
    return styled + (" " * extra)


def _sev_style(sev: Severity, p: Palette) -> tuple[str, str, str]:
    if sev == Severity.CRITICAL:
        return (f"{p.bold}{p.red_bg} CRIT {p.reset}", p.red, "CRITICAL")
    if sev == Severity.HIGH:
        return (f"{p.bold}{p.orange} HIGH {p.reset}", p.orange, "HIGH")
    if sev == Severity.MEDIUM:
        return (f"{p.bold}{p.yellow} MED  {p.reset}", p.yellow, "MEDIUM")
    return (f"{p.bold}{p.cyan} LOW  {p.reset}", p.cyan, "LOW")


def _wrap_field(label: str, value: str, rail: str, p: Palette, width: int = BOX_WIDTH - 10) -> list[str]:
    wrapped = textwrap.wrap(value, width=max(30, width)) or [value]
    lines = [f"  {rail}  {p.gray}{label:<4}:{p.reset} {wrapped[0]}"]
    for cont in wrapped[1:]:
        lines.append(f"  {rail}        {cont}")
    return lines


def _format_duration(ms: float) -> str:
    if ms < 1000:
        return f"{ms:.0f} ms"
    return f"{ms / 1000.0:.2f} s"


def _layer_status(result: ScanResult, rule_prefixes: tuple[str, ...]) -> tuple[str, str]:
    hits = [f for f in result.findings if f.rule_id.startswith(rule_prefixes)]
    if not hits:
        return ("✔", "clean")
    worst = max(f.severity for f in hits)
    if worst >= Severity.HIGH:
        return ("✘", f"{len(hits)} hit{'s' if len(hits) != 1 else ''}")
    return ("▲", f"{len(hits)} note{'s' if len(hits) != 1 else ''}")


def render_terminal_report(
    result: ScanResult,
    stream: TextIO | None = None,
    use_color: bool | None = None,
) -> None:
    out = stream or sys.stderr
    if use_color is None:
        use_color = (not os.environ.get("NO_COLOR")) and hasattr(out, "isatty") and out.isatty()
    p = Palette(use_color)

    h_rule = "─" * BOX_WIDTH

    # ── Header Box ──────────────────────────────────────────────
    out.write(f"\n{p.cyan}╭{h_rule}╮{p.reset}\n")

    title_plain = "  STREAK-HUB SECURITY & POLINRIDER SCANNER"
    title_styled = f"  {p.bold}{p.cyan}STREAK-HUB{p.reset} {p.bold}SECURITY & POLINRIDER SCANNER{p.reset}"
    out.write(f"{p.cyan}│{p.reset}{_pad_line(title_plain, title_styled)}{p.cyan}│{p.reset}\n")

    meta_plain = (
        f"  Mode: {result.mode}   |   IOC DB: {result.ioc_version}   |   "
        f"Time: {_format_duration(result.duration_ms)}"
    )
    meta_styled = (
        f"  {p.gray}Mode:{p.reset} {p.bold}{result.mode}{p.reset}   {p.gray}|{p.reset}   "
        f"{p.gray}IOC DB:{p.reset} {result.ioc_version}   {p.gray}|{p.reset}   "
        f"{p.gray}Time:{p.reset} {_format_duration(result.duration_ms)}"
    )
    out.write(f"{p.cyan}│{p.reset}{_pad_line(meta_plain, meta_styled)}{p.cyan}│{p.reset}\n")

    out.write(f"{p.cyan}├{h_rule}┤{p.reset}\n")

    # ── Protection Layers Matrix ────────────────────────────────
    pr_sym, pr_txt = _layer_status(result, ("PR-", "IOC-"))
    mw_sym, mw_txt = _layer_status(result, ("MW-",))
    sec_sym, sec_txt = _layer_status(result, ("SEC-", "HYG-"))
    sc_sym, sc_txt = _layer_status(result, ("SC-",))
    yara_sym = "✔" if result.yara_status == "enabled" else "○"
    yara_txt = "enabled" if result.yara_status == "enabled" else "optional"

    def _color_sym(sym: str) -> str:
        if sym == "✔":
            return f"{p.green}{sym}{p.reset}"
        if sym == "✘":
            return f"{p.red}{sym}{p.reset}"
        if sym == "▲":
            return f"{p.yellow}{sym}{p.reset}"
        return f"{p.gray}{sym}{p.reset}"

    rows = [
        ((pr_sym, "PolinRider & VS Code", pr_txt), (sec_sym, "Secrets & Hygiene", sec_txt)),
        ((mw_sym, "General Malware", mw_txt), (sc_sym, "Supply Chain & CI", sc_txt)),
        ((yara_sym, "YARA Engine", yara_txt), ("●", "Files Scanned", f"{result.scanned_files} ({result.skipped_files} skipped)")),
    ]
    for (s1, l1, t1), (s2, l2, t2) in rows:
        left_plain = f"  {s1} {l1:<21} {t1:<10}"
        left_styled = f"  {_color_sym(s1)} {l1:<21} {p.gray}{t1:<10}{p.reset}"
        right_plain = f"{s2} {l2:<18} {t2}"
        right_styled = f"{_color_sym(s2)} {l2:<18} {p.gray}{t2}{p.reset}"
        full_plain = left_plain + right_plain
        full_styled = left_styled + right_styled
        out.write(f"{p.cyan}│{p.reset}{_pad_line(full_plain, full_styled)}{p.cyan}│{p.reset}\n")

    out.write(f"{p.cyan}╰{h_rule}╯{p.reset}\n")

    # ── Errors ──────────────────────────────────────────────────
    if result.errors:
        out.write("\n")
        for err in result.errors:
            out.write(f"  {p.bold}{p.red}✘ ERROR{p.reset} {err}\n")

    # ── Findings List ───────────────────────────────────────────
    ordered: list[Finding] = sorted(
        result.findings,
        key=lambda f: (-int(f.severity), f.file, f.line or 0),
    )
    if ordered:
        out.write(f"\n  {p.bold}FINDINGS ({len(ordered)}){p.reset}\n")
        out.write(f"  {p.gray}{'─' * (BOX_WIDTH - 2)}{p.reset}\n")
        for finding in ordered:
            badge, accent, _ = _sev_style(finding.severity, p)
            rail = f"{accent}┃{p.reset}"
            loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
            out.write(f"  {rail} {badge} {p.bold}{finding.category}{p.reset} {p.gray}({finding.rule_id}){p.reset}\n")
            for line in _wrap_field("File", loc, rail, p):
                out.write(line + "\n")
            for line in _wrap_field("Note", finding.message, rail, p):
                out.write(line + "\n")
            if finding.evidence:
                for line in _wrap_field("Ref", finding.evidence, rail, p):
                    out.write(line + "\n")
            for line in _wrap_field("Fix", finding.hint, rail, p):
                out.write(line + "\n")
            out.write("\n")

    # ── Summary Footer ──────────────────────────────────────────
    counts = result.counts_by_severity()
    out.write(f"{p.gray}╭{h_rule}╮{p.reset}\n")

    stat_plain = (
        f"  CRIT: {counts['CRITICAL']}   |   "
        f"HIGH: {counts['HIGH']}   |   "
        f"MED: {counts['MEDIUM']}   |   "
        f"LOW: {counts['LOW']}   |   "
        f"Files: {result.scanned_files}"
    )
    stat_styled = (
        f"  {p.red}{p.bold}CRIT:{p.reset} {counts['CRITICAL']}   {p.gray}|{p.reset}   "
        f"{p.orange}{p.bold}HIGH:{p.reset} {counts['HIGH']}   {p.gray}|{p.reset}   "
        f"{p.yellow}{p.bold}MED:{p.reset} {counts['MEDIUM']}   {p.gray}|{p.reset}   "
        f"{p.cyan}{p.bold}LOW:{p.reset} {counts['LOW']}   {p.gray}|{p.reset}   "
        f"{p.bold}Files:{p.reset} {result.scanned_files}"
    )
    out.write(f"{p.gray}│{p.reset}{_pad_line(stat_plain, stat_styled)}{p.gray}│{p.reset}\n")
    out.write(f"{p.gray}├{h_rule}┤{p.reset}\n")

    if result.blocked:
        verdict_plain = f"  ✘ COMMIT/SCAN BLOCKED — {result.block_reason}"
        verdict_styled = f"  {p.bold}{p.red}✘ COMMIT/SCAN BLOCKED{p.reset} — {result.block_reason}"
        out.write(f"{p.gray}│{p.reset}{_pad_line(verdict_plain, verdict_styled)}{p.gray}│{p.reset}\n")
        hint_plain = "  Fix the flagged findings above and re-run your commit."
        hint_styled = f"  {p.gray}Fix the flagged findings above and re-run your commit.{p.reset}"
        out.write(f"{p.gray}│{p.reset}{_pad_line(hint_plain, hint_styled)}{p.gray}│{p.reset}\n")
    elif counts["MEDIUM"] > 0 or counts["LOW"] > 0:
        verdict_plain = "  ▲ PASSED WITH REVIEW ITEMS — Check MEDIUM/LOW notes above."
        verdict_styled = f"  {p.bold}{p.yellow}▲ PASSED WITH REVIEW ITEMS{p.reset} — Check MEDIUM/LOW notes above."
        out.write(f"{p.gray}│{p.reset}{_pad_line(verdict_plain, verdict_styled)}{p.gray}│{p.reset}\n")
    else:
        verdict_plain = "  ✔ SECURITY CHECK PASSED — No threats or secrets detected."
        verdict_styled = f"  {p.bold}{p.green}✔ SECURITY CHECK PASSED{p.reset} — No threats or secrets detected."
        out.write(f"{p.gray}│{p.reset}{_pad_line(verdict_plain, verdict_styled)}{p.gray}│{p.reset}\n")

    out.write(f"{p.gray}╰{h_rule}╯{p.reset}\n\n")


def render_json_report(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)
