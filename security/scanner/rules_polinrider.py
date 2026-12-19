"""Dedicated PolinRider campaign & config-injection detection rules."""

from __future__ import annotations

import os
import re
from pathlib import PurePosixPath
from typing import Any

from .ioc_loader import IOCDatabase
from .models import Finding, ScanTarget, Severity
from .utils import find_line_number


def _match_regex(pattern: str, text: str, flags: int = re.IGNORECASE) -> re.Match[str] | None:
    return re.search(pattern, text, flags)


def scan_polinrider(
    target: ScanTarget,
    ioc_db: IOCDatabase,
    policy: dict[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    ioc = ioc_db.polinrider
    path_lower = target.path.lower()
    name_lower = PurePosixPath(target.path).name.lower()
    ext_lower = PurePosixPath(target.path).suffix.lower()

    # 1. Exact SHA-256 hash database check
    if target.sha256 in ioc_db.hashes:
        sev, label = ioc_db.hashes[target.sha256]
        findings.append(
            Finding(
                file=target.path,
                severity=sev,
                category="Known Malware Hash",
                rule_id="IOC-SHA256",
                message=f"File SHA-256 matches known malware signature: {label}.",
                hint="Remove this file immediately and investigate how it entered the workspace.",
                evidence=f"sha256:{target.sha256[:16]}...",
            )
        )

    # 2. Suspicious PolinRider dropper filenames
    suspicious_names = {s.lower() for s in ioc.get("suspicious_filenames", [])}
    if name_lower in suspicious_names:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="PolinRider Dropper File",
                rule_id="PR-FILENAME",
                message=f'Known malware-associated filename "{PurePosixPath(target.path).name}" detected.',
                hint="Remove the file and check git history / running processes.",
            )
        )

    # 3. Suspicious executable/script extensions
    suspicious_exts = {e.lower() for e in ioc.get("suspicious_script_extensions", [])}
    if ext_lower in suspicious_exts:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.HIGH,
                category="Suspicious Script Extension",
                rule_id="PR-SCRIPT-EXT",
                message=f'Blocked executable/script extension "{ext_lower}" in web repository.',
                hint="Remove this script file unless explicitly reviewed and authorized.",
            )
        )

    # 4. Executable scripts inside public/fonts/ or fonts/
    font_script_exts = {e.lower() for e in ioc.get("font_dir_script_extensions", [])}
    if ("/fonts/" in f"/{path_lower}") and ext_lower in font_script_exts:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="PolinRider Font-Dir Script",
                rule_id="PR-FONT-SCRIPT",
                message=f'Script file ("{ext_lower}") is not allowed inside a fonts directory.',
                hint="Delete this file immediately; PolinRider hides JS/shell loaders in font directories.",
            )
        )

    # 5. Disguised text/script payload with binary font/image extension
    disguised_exts = {e.lower() for e in ioc.get("disguised_asset_extensions", [])}
    if ext_lower in disguised_exts and not target.is_binary and not target.is_symlink and target.size > 0:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="Disguised Asset Payload",
                rule_id="PR-FAKE-ASSET",
                message=f'File has asset extension "{ext_lower}" but contains plain text instead of binary data.',
                hint="Inspect or delete this file; PolinRider commonly hides Node.js payloads as .ttf/.woff2/.llf.",
            )
        )

    if target.is_binary or target.is_symlink or not target.text:
        return findings

    text = target.text

    # 6. VS Code tasks.json / settings.json / launch.json — block ANY automated tasks or stealth execution
    if path_lower.endswith((".vscode/tasks.json", ".vscode/settings.json", ".vscode/launch.json")):
        if m := _match_regex(r'"runOn"\s*:\s*"[^"]+"', text):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.CRITICAL,
                    category="Blocked VS Code Automated Task",
                    rule_id="PR-VSCODE-RUNON",
                    message=f'Automated VS Code task trigger detected ({m.group(0)}). No automated tasks are allowed.',
                    hint='Remove all "runOn" triggers from VS Code workspace configuration.',
                    line=find_line_number(text, m.start()),
                )
            )
        if m := _match_regex(r'"task\.allowAutomaticTasks"\s*:\s*(true|"on"|"auto")', text):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.CRITICAL,
                    category="Blocked VS Code Auto-Tasks Setting",
                    rule_id="PR-VSCODE-AUTOTASK",
                    message=f'Workspace enables automatic tasks ({m.group(0)}). Only "off" or false is permitted.',
                    hint='Set "task.allowAutomaticTasks": "off" or remove it from .vscode/settings.json.',
                    line=find_line_number(text, m.start()),
                )
            )
        if path_lower.endswith(".vscode/settings.json"):
            if m := _match_regex(r'"tasks"\s*:\s*[\[{]', text):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.HIGH,
                        category="Blocked Inline VS Code Tasks",
                        rule_id="PR-VSCODE-SETTINGS-TASKS",
                        message="Task definitions inside .vscode/settings.json are not allowed.",
                        hint="Remove inline task definitions from .vscode/settings.json.",
                        line=find_line_number(text, m.start()),
                    )
                )
        if path_lower.endswith(".vscode/tasks.json"):
            if m := _match_regex(r'"command"\s*:\s*"(node|python3?|bash|sh|zsh|cmd|powershell|pwsh|curl|wget|npx|bun|deno)(\.exe)?"', text):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.HIGH,
                        category="Suspicious VS Code Task Command",
                        rule_id="PR-VSCODE-TASK-CMD",
                        message=f"VS Code task invokes interpreter/network binary ({m.group(1)}).",
                        hint="Remove arbitrary shell/interpreter execution tasks from .vscode/tasks.json.",
                        line=find_line_number(text, m.start()),
                    )
                )
        if m := _match_regex(r'"terminal\.integrated\.hideOnStartup"\s*:\s*"always"', text):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.HIGH,
                    category="PolinRider Stealth Terminal",
                    rule_id="PR-VSCODE-HIDETERM",
                    message='Hidden startup terminal configured ("terminal.integrated.hideOnStartup": "always").',
                    hint="Remove hidden terminal settings from .vscode/settings.json.",
                    line=find_line_number(text, m.start()),
                )
            )
        hide_m = _match_regex(r'"hide"\s*:\s*true', text)
        reveal_m = _match_regex(r'"reveal"\s*:\s*"never"', text)
        if hide_m and reveal_m:
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.HIGH,
                    category="PolinRider Stealth Task",
                    rule_id="PR-VSCODE-STEALTH",
                    message='Stealth task presentation detected ("hide": true and "reveal": "never").',
                    hint="Remove stealth presentation flags from .vscode/tasks.json.",
                    line=find_line_number(text, hide_m.start()),
                )
            )
        if m := _match_regex(r'\.(ttf|otf|woff2?|eot|png|jpe?g|gif|ico|llf)\b', text):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.CRITICAL,
                    category="PolinRider Asset Execution",
                    rule_id="PR-VSCODE-ASSET-EXEC",
                    message="VS Code config references a font/image asset (known disguised script vector).",
                    hint="Remove commands that execute or reference static asset files.",
                    line=find_line_number(text, m.start()),
                )
            )

    # 7. Suspicious .gitignore entries hiding malware
    if name_lower == ".gitignore":
        bad_entries = {e.lower() for e in ioc.get("suspicious_gitignore_entries", [])}
        for line_no, raw_line in enumerate(text.split("\n"), start=1):
            entry = raw_line.strip().lower().lstrip("./")
            if entry in bad_entries:
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.HIGH,
                        category="PolinRider .gitignore Tampering",
                        rule_id="PR-GITIGNORE-HIDE",
                        message=f'Malware-associated entry "{raw_line.strip()}" found in .gitignore.',
                        hint="Remove suspicious malware entries from .gitignore.",
                        line=line_no,
                    )
                )

    # 8. Build/config file trailing whitespace padding & injected loader code
    config_targets = {c.lower() for c in policy.get("config_injection_targets", [])}
    is_config_target = name_lower in config_targets
    if is_config_target:
        for line_no, line in enumerate(text.split("\n"), start=1):
            # PolinRider pads lines with hundreds of spaces/tabs before appending JS loader
            pad_match = re.search(r"[ \t]{80,}(\S.*)$", line)
            if pad_match:
                trailing = pad_match.group(1)
                if re.search(r"(require\(|createRequire|eval\(|Function\(|global\[|child_process|import\(|Buffer\.from|_V|_\$_)", trailing):
                    findings.append(
                        Finding(
                            file=target.path,
                            severity=Severity.CRITICAL,
                            category="PolinRider Config Injection",
                            rule_id="PR-CONFIG-PADDING-EXEC",
                            message="Executable JavaScript detected after long whitespace padding in config file.",
                            hint="Inspect the end of the line off-screen and restore a clean config file.",
                            line=line_no,
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            file=target.path,
                            severity=Severity.MEDIUM,
                            category="Suspicious Config Padding",
                            rule_id="PR-CONFIG-PADDING",
                            message="Config file line contains 80+ spaces/tabs hiding trailing content.",
                            hint="Inspect off-screen trailing content on this line.",
                            line=line_no,
                        )
                    )
        # Check suspicious trailing code after `module.exports = ...` or `export default ...`
        export_match = re.search(r"(module\.exports\s*=|export\s+default\s+)", text)
        if export_match:
            after = text[export_match.start() :]
            if re.search(r"(createRequire\s*\(|child_process|global\s*\[\s*['\"][!_]|_V['\"]\s*\]|_\$_[0-9a-f]{3,6})", after):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.CRITICAL,
                        category="PolinRider Trailing Config Payload",
                        rule_id="PR-CONFIG-TRAILING",
                        message="Suspicious loader code appended after configuration export statement.",
                        hint="Remove injected code after the legitimate config export.",
                        line=find_line_number(text, export_match.start()),
                    )
                )

    # 9. PolinRider JS loader markers anywhere in text files (corroborating check)
    marker_hits = 0
    first_marker_line = None
    for pat in ioc.get("js_loader_markers", []):
        if m := re.search(pat, text):
            marker_hits += 1
            if first_marker_line is None:
                first_marker_line = find_line_number(text, m.start())
    has_create_require = bool(re.search(r"\bcreateRequire\s*\(", text))
    if marker_hits >= 2 or (marker_hits >= 1 and (has_create_require or is_config_target)):
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="PolinRider JS Loader Signature",
                rule_id="PR-JS-LOADER",
                message="Multiple PolinRider-style obfuscation/bootstrap markers detected.",
                hint="Remove the obfuscated loader and audit the entire commit for compromise.",
                line=first_marker_line,
            )
        )
    elif marker_hits == 1:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.MEDIUM,
                category="Suspicious Loader Marker",
                rule_id="PR-JS-LOADER-WEAK",
                message="Single PolinRider-like global/obfuscator marker detected.",
                hint="Verify this file is legitimate and not an obfuscated payload.",
                line=first_marker_line,
            )
        )

    # 10. Blockchain dead-drop (EtherHiding) C2 indicators in code/config
    bc_hits = sum(1 for pat in ioc.get("blockchain_dead_drop_indicators", []) if re.search(pat, text, re.IGNORECASE))
    if bc_hits >= 2 and re.search(r"(eval\(|Function\(|child_process|spawn\(|exec\(|Buffer\.from)", text):
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.HIGH,
                category="PolinRider Blockchain C2 Pattern",
                rule_id="PR-ETHERHIDING",
                message="Blockchain RPC/explorer queries combined with dynamic execution (EtherHiding C2 pattern).",
                hint="Verify whether blockchain queries are genuinely required by the application.",
            )
        )

    # 11. Git history timestamp tampering scripts
    for pat in ioc.get("git_history_tamper_markers", []):
        if m := re.search(pat, text, re.IGNORECASE):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.HIGH,
                    category="Git History Tampering Script",
                    rule_id="PR-GIT-TAMPER",
                    message="Script manipulates git commit timestamps or force-pushes history.",
                    hint="Remove automated git-history rewriting scripts.",
                    line=find_line_number(text, m.start()),
                )
            )
            break

    # 12. Known malicious domains/IPs/wallets from IOC DB (when populated)
    for field, label in [
        ("known_domains", "Known Malicious Domain"),
        ("known_ips", "Known Malicious IP"),
        ("known_wallets", "Known Malicious Wallet"),
    ]:
        for indicator in ioc.get(field, []):
            if indicator and indicator.lower() in text.lower():
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.CRITICAL,
                        category=label,
                        rule_id=f"PR-{field.upper()}",
                        message=f"Matched IOC from PolinRider intelligence database ({label}).",
                        hint="Investigate and remove the malicious reference immediately.",
                    )
                )

    return findings
