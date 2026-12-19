"""Optional YARA rule runner (gracefully degrades when yara is absent)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import Finding, ScanTarget, Severity


def yara_available() -> bool:
    return shutil.which("yara") is not None


def run_yara_on_target(target: ScanTarget, yara_dir: Path) -> list[Finding]:
    """Run all .yar/.yara rules in yara_dir against target bytes safely."""
    if not yara_dir.exists() or target.is_symlink or not target.data:
        return []
    rule_files = sorted(list(yara_dir.glob("*.yar")) + list(yara_dir.glob("*.yara")))
    if not rule_files:
        return []

    findings: list[Finding] = []
    with tempfile.NamedTemporaryFile(delete=True) as tmp:
        tmp.write(target.data)
        tmp.flush()
        for rule_file in rule_files:
            proc = subprocess.run(
                ["yara", "-w", str(rule_file), tmp.name],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                parts = line.strip().split()
                if not parts:
                    continue
                rule_name = parts[0]
                findings.append(
                    Finding(
                        file=target.path,
                        severity=Severity.CRITICAL,
                        category="YARA Signature Match",
                        rule_id=f"YARA-{rule_name}",
                        message=f"Matched YARA rule '{rule_name}' from {rule_file.name}.",
                        hint="Inspect the flagged file immediately; do not execute it.",
                    )
                )
    return findings
