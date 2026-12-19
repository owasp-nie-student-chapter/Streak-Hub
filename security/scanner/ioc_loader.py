"""Safe offline loader for policy and IOC databases."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity


@dataclass
class IOCDatabase:
    version: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)
    polinrider: dict[str, Any] = field(default_factory=dict)
    hashes: dict[str, tuple[Severity, str]] = field(default_factory=dict)
    malicious_packages: dict[str, Any] = field(default_factory=dict)


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def load_hashes(path: Path) -> dict[str, tuple[Severity, str]]:
    hashes: dict[str, tuple[Severity, str]] = {}
    if not path.exists():
        return hashes
    with path.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) < 3:
                continue
            digest, sev_str, label = parts[0].lower(), parts[1].upper(), parts[2]
            if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest):
                continue
            try:
                sev = Severity[sev_str]
            except KeyError:
                sev = Severity.CRITICAL
            hashes[digest] = (sev, label)
    return hashes


def load_policy(security_dir: Path) -> dict[str, Any]:
    policy_path = security_dir / "config" / "policy.json"
    if not policy_path.exists():
        raise FileNotFoundError(f"Missing security policy: {policy_path}")
    return load_json(policy_path)


def load_ioc_database(security_dir: Path) -> IOCDatabase:
    ioc_dir = security_dir / "ioc"
    metadata = load_json(ioc_dir / "metadata.json") if (ioc_dir / "metadata.json").exists() else {}
    polinrider = load_json(ioc_dir / "polinrider.json") if (ioc_dir / "polinrider.json").exists() else {}
    packages = load_json(ioc_dir / "malicious_packages.json") if (ioc_dir / "malicious_packages.json").exists() else {}
    hashes = load_hashes(ioc_dir / "hashes.sha256")
    return IOCDatabase(
        version=str(metadata.get("ioc_version", "unknown")),
        metadata=metadata,
        polinrider=polinrider,
        hashes=hashes,
        malicious_packages=packages,
    )
