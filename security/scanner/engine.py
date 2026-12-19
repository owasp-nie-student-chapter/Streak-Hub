"""Main orchestration engine for Streak-Hub security scanner."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from .ioc_loader import IOCDatabase, load_ioc_database, load_policy
from .models import Finding, ScanResult, ScanTarget, Severity
from .rules_malware import scan_malware
from .rules_polinrider import scan_polinrider
from .rules_secrets import scan_secrets_and_hygiene
from .rules_supplychain import scan_supply_chain
from .utils import (
    collect_path_targets,
    collect_repo_targets,
    collect_staged_targets,
    is_self_excluded,
)
from .yara_runner import run_yara_on_target, yara_available


def evaluate_policy(result: ScanResult, policy: dict[str, Any], strict_medium: bool = False) -> None:
    counts = result.counts_by_severity()
    blocking_names = {s.upper() for s in policy.get("blocking_severities", ["CRITICAL", "HIGH"])}
    med_threshold = int(policy.get("medium_block_threshold", 2))

    if result.errors:
        result.blocked = True
        result.block_reason = "Scanner encountered errors (fail-closed)."
        return

    for sev_name in ("CRITICAL", "HIGH"):
        if sev_name in blocking_names and counts[sev_name] > 0:
            result.blocked = True
            result.block_reason = f"Found {counts['CRITICAL']} CRITICAL and {counts['HIGH']} HIGH severity finding(s)."
            return

    if strict_medium and counts["MEDIUM"] > 0:
        result.blocked = True
        result.block_reason = f"Strict mode blocked {counts['MEDIUM']} MEDIUM finding(s)."
        return

    if counts["MEDIUM"] >= med_threshold:
        result.blocked = True
        result.block_reason = (
            f"Found {counts['MEDIUM']} corroborating MEDIUM finding(s) "
            f"(threshold: {med_threshold})."
        )
        return

    result.blocked = False
    result.block_reason = ""


def scan_targets(
    targets: list[ScanTarget],
    mode: str,
    security_dir: Path,
    policy: dict[str, Any],
    ioc_db: IOCDatabase,
    strict_medium: bool = False,
) -> ScanResult:
    start_ts = time.perf_counter()
    use_yara = yara_available()
    yara_dir = security_dir / "yara"
    result = ScanResult(
        mode=mode,
        ioc_version=ioc_db.version,
        yara_status="enabled" if use_yara else "not-installed",
    )
    self_exclusions = policy.get("self_exclusion_paths", [])
    max_size = int(policy.get("max_file_size_bytes", 10 * 1024 * 1024))

    for target in targets:
        if is_self_excluded(target.path, self_exclusions):
            result.skipped_files += 1
            continue

        result.scanned_files += 1

        if target.size > max_size:
            result.findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.LOW,
                    category="Oversized File Skipped Content Scan",
                    rule_id="ENG-SIZE-LIMIT",
                    message=f"File ({target.size} bytes) exceeded max content scan size ({max_size} bytes).",
                    hint="Inspect oversized files manually or scan in CI.",
                )
            )
            continue

        result.findings.extend(scan_polinrider(target, ioc_db, policy))
        result.findings.extend(scan_malware(target, policy))
        result.findings.extend(scan_secrets_and_hygiene(target, policy))
        result.findings.extend(scan_supply_chain(target, ioc_db))

        if use_yara:
            result.findings.extend(run_yara_on_target(target, yara_dir))

    evaluate_policy(result, policy, strict_medium=strict_medium)
    result.duration_ms = (time.perf_counter() - start_ts) * 1000.0
    return result


def run_scan(
    mode: str,
    repo_root: Path,
    security_dir: Path,
    target_path: Path | None = None,
    strict_medium: bool = False,
) -> ScanResult:
    policy = load_policy(security_dir)
    ioc_db = load_ioc_database(security_dir)
    excluded_dirs = policy.get("excluded_dirs_in_repo_scan", [])

    if mode == "staged":
        targets, skipped = collect_staged_targets(repo_root)
    elif mode == "repo":
        targets, skipped = collect_repo_targets(repo_root, excluded_dirs)
    elif mode == "path":
        if target_path is None:
            raise ValueError("target_path is required when mode='path'")
        targets, skipped = collect_path_targets(target_path, excluded_dirs)
    else:
        raise ValueError(f"Unsupported scan mode: {mode}")

    result = scan_targets(
        targets=targets,
        mode=mode,
        security_dir=security_dir,
        policy=policy,
        ioc_db=ioc_db,
        strict_medium=strict_medium,
    )
    result.skipped_files += skipped
    return result
