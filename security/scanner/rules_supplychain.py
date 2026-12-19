"""Supply-chain security checks: package.json, lockfiles, and GitHub Actions."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from .ioc_loader import IOCDatabase
from .models import Finding, ScanTarget, Severity


def _levenshtein(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (catches adjacent transpositions like axois -> axios)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _scan_package_json(target: ScanTarget, ioc_db: IOCDatabase) -> list[Finding]:
    findings: list[Finding] = []
    try:
        pkg = json.loads(target.text)
    except json.JSONDecodeError:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.LOW,
                category="Malformed package.json",
                rule_id="SC-PKG-JSON",
                message="Could not parse package.json for supply-chain checks.",
            )
        )
        return findings

    if not isinstance(pkg, dict):
        return findings

    # 1. Dangerous lifecycle scripts
    scripts = pkg.get("scripts", {})
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare", "prepublishOnly"):
            cmd = scripts.get(hook)
            if not isinstance(cmd, str):
                continue
            if re.search(r"(curl|wget|powershell|node\s+-e|eval\(|base64|\.ttf|\.woff|config\.bat)", cmd, re.IGNORECASE):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.CRITICAL,
                        category="Malicious Install Script",
                        rule_id="SC-LIFECYCLE-EXEC",
                        message=f'Lifecycle script "{hook}" contains suspicious download/execution behavior.',
                        hint="Inspect and remove unauthorized commands in package.json scripts.",
                    )
                )
            elif hook in ("preinstall", "postinstall"):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.MEDIUM,
                        category="Lifecycle Install Script",
                        rule_id="SC-LIFECYCLE-HOOK",
                        message=f'Package defines "{hook}" script; verify it is required and safe.',
                        hint="Review lifecycle scripts carefully during dependency updates.",
                    )
                )

    # 2. Known malicious deps, suspicious git/http URLs, and typosquatting
    pkg_ioc = ioc_db.malicious_packages
    known_bad = {p.lower() for p in pkg_ioc.get("known_malicious_packages", [])}
    popular = [p.lower() for p in pkg_ioc.get("popular_packages_for_typosquat_check", [])]
    bad_patterns = pkg_ioc.get("suspicious_package_name_patterns", [])

    for dep_section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(dep_section, {})
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            name_l = name.lower()
            spec_s = str(spec)
            if name_l in known_bad:
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.CRITICAL,
                        category="Known Malicious Package",
                        rule_id="SC-KNOWN-BAD-DEP",
                        message=f'Dependency "{name}" is listed in malicious_packages.json.',
                        hint="Remove this package immediately and audit lockfile + environment.",
                    )
                )
            if re.match(r"^(https?://|git\+|git://)", spec_s, re.IGNORECASE):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.HIGH,
                        category="Untrusted External Dependency",
                        rule_id="SC-REMOTE-DEP",
                        message=f'Dependency "{name}" uses a direct URL/git spec instead of a pinned registry version.',
                        hint="Prefer pinned versions from the official npm registry.",
                    )
                )
            if any(re.search(pat, name_l) for pat in bad_patterns):
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.HIGH,
                        category="Suspicious Package Name",
                        rule_id="SC-SUSP-PKG-NAME",
                        message=f'Dependency "{name}" matches suspicious package naming pattern.',
                        hint="Verify the exact package name and publisher on npmjs.com.",
                    )
                )
            # Lightweight typosquatting check (edit distance 1 against popular packages)
            if name_l not in popular and len(name_l) >= 4:
                for ref in popular:
                    if _levenshtein(name_l, ref) == 1:
                        findings.append(
                            Finding(
                                file=target.path,
                                severity=Severity.MEDIUM,
                                category="Possible Typosquatting",
                                rule_id="SC-TYPOSQUAT",
                                message=f'Dependency "{name}" is 1 edit away from popular package "{ref}".',
                                hint="Double-check spelling to avoid installing a typosquatted package.",
                            )
                        )
                        break

    return findings


def _scan_github_workflow(target: ScanTarget) -> list[Finding]:
    findings: list[Finding] = []
    text = target.text
    if re.search(r"pull_request_target\b", text) and re.search(r"\$\{\{\s*github\.event\.pull_request\.head\.", text):
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.HIGH,
                category="Insecure GitHub Workflow",
                rule_id="SC-GHA-PR-TARGET",
                message="pull_request_target combined with untrusted PR head ref checkout/execution.",
                hint="Avoid executing untrusted fork code under pull_request_target privileges.",
            )
        )
    if re.search(r"(curl|wget)[^|\n;]{1,200}\|\s*(sh|bash)\b", text, re.IGNORECASE):
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.HIGH,
                category="Unsafe Workflow Script",
                rule_id="SC-GHA-PIPE-SH",
                message="GitHub Actions workflow pipes a remote download directly into a shell.",
                hint="Download, verify checksum, or use a pinned official action instead.",
            )
        )
    return findings


def scan_supply_chain(target: ScanTarget, ioc_db: IOCDatabase) -> list[Finding]:
    if target.is_binary or target.is_symlink or not target.text:
        return []
    name_lower = PurePosixPath(target.path).name.lower()
    path_lower = target.path.lower()

    if name_lower == "package.json":
        return _scan_package_json(target, ioc_db)
    if path_lower.startswith(".github/workflows/") and name_lower.endswith((".yml", ".yaml")):
        return _scan_github_workflow(target)
    return []
