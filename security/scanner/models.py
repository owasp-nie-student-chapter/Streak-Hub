"""Data models and redaction utilities for Streak-Hub security scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


def redact_secret(value: str, keep_prefix: int = 3) -> str:
    """Redact sensitive values so secrets are never printed in reports."""
    if not value:
        return "***[REDACTED]***"
    cleaned = value.strip()
    if len(cleaned) <= keep_prefix + 2:
        return "***[REDACTED]***"
    return f"{cleaned[:keep_prefix]}***[REDACTED]***"


@dataclass
class Finding:
    file: str
    severity: Severity
    category: str
    rule_id: str
    message: str
    hint: str = "Review and remove the flagged content before committing."
    line: int | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "file": self.file,
            "severity": self.severity.label,
            "category": self.category,
            "rule_id": self.rule_id,
            "message": self.message,
            "hint": self.hint,
        }
        if self.line is not None:
            data["line"] = self.line
        if self.evidence is not None:
            data["evidence"] = self.evidence
        return data


@dataclass
class ScanTarget:
    path: str
    data: bytes
    mode: str = "100644"
    status: str = "M"
    is_symlink: bool = False
    symlink_target: str | None = None
    is_binary: bool = False
    text: str = ""
    sha256: str = ""
    size: int = 0


@dataclass
class ScanResult:
    mode: str
    scanned_files: int = 0
    skipped_files: int = 0
    findings: list[Finding] = field(default_factory=list)
    blocked: bool = False
    block_reason: str = ""
    yara_status: str = "skipped"
    ioc_version: str = "unknown"
    duration_ms: float = 0.0
    errors: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.label: 0 for sev in Severity}
        for f in self.findings:
            counts[f.severity.label] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "ioc_version": self.ioc_version,
            "yara_status": self.yara_status,
            "duration_ms": round(self.duration_ms, 2),
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "blocked": self.blocked,
            "block_reason": self.block_reason,
            "counts": self.counts_by_severity(),
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }
