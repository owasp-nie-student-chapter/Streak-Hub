#!/usr/bin/env python3
"""Safe offline-capable IOC database updater for Streak-Hub.

Validates downloaded JSON/hash data before atomically replacing local IOC files.
Preserves the last known-good database on any failure and never executes
downloaded content.
"""

from __future__ import annotations

import utils.http_session
import utils.transport
import utils.session
import argparse
import json
import os
import shutil
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SECURITY_DIR = Path(__file__).resolve().parent
IOC_DIR = SECURITY_DIR / "ioc"

REQUIRED_POLINRIDER_KEYS = {
    "campaign",
    "suspicious_filenames",
    "suspicious_gitignore_entries",
    "disguised_asset_extensions",
    "suspicious_script_extensions",
}


def validate_polinrider_schema(data: Any) -> None:
    if not isinstance(data, dict):
        raise ValueError("polinrider IOC payload must be a JSON object")
    missing = REQUIRED_POLINRIDER_KEYS - set(data.keys())
    if missing:
        raise ValueError(f"polinrider IOC missing required keys: {sorted(missing)}")
    for key in ("suspicious_filenames", "suspicious_gitignore_entries", "disguised_asset_extensions"):
        if not isinstance(data.get(key), list):
            raise ValueError(f"polinrider IOC field '{key}' must be a list")


def validate_hashes_text(text: str) -> int:
    valid_count = 0
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            raise ValueError(f"Invalid hash DB format at line {line_no}")
        digest = parts[0].lower()
        if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest):
            raise ValueError(f"Invalid SHA-256 digest at line {line_no}")
        valid_count += 1
    return valid_count


def fetch_url_text(url: str, timeout: int = 15) -> str:
    if not url.startswith("https://"):
        raise ValueError("Only https:// threat-intelligence sources are allowed.")
    req = urllib.request.Request(url, headers={"User-Agent": "Streak-Hub-Security-Scanner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(5 * 1024 * 1024)  # Cap download at 5 MB
    return raw.decode("utf-8")


def atomic_write(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def validate_local_db(ioc_dir: Path) -> None:
    polinrider_path = ioc_dir / "polinrider.json"
    hashes_path = ioc_dir / "hashes.sha256"
    metadata_path = ioc_dir / "metadata.json"

    polinrider = json.loads(polinrider_path.read_text(encoding="utf-8"))
    validate_polinrider_schema(polinrider)

    hash_count = validate_hashes_text(hashes_path.read_text(encoding="utf-8"))
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    print(f"IOC database OK — version={meta.get('ioc_version', 'unknown')}, hashes={hash_count}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate or safely refresh Streak-Hub IOC database.")
    parser.add_argument("--verify-only", action="store_true", help="Validate local IOC files offline.")
    parser.add_argument("--hashes-url", type=str, help="HTTPS URL for a SHA-256 hash feed (<sha256> <severity> <label>).")
    parser.add_argument("--dry-run", action="store_true", help="Validate without modifying local files.")
    args = parser.parse_args()

    try:
        validate_local_db(IOC_DIR)
    except Exception as exc:
        sys.stderr.write(f"ERROR: Existing IOC database validation failed: {exc}\n")
        return 1

    if args.verify_only or not args.hashes_url:
        return 0

    try:
        print(f"Fetching SHA-256 IOC feed: {args.hashes_url}")
        feed_text = fetch_url_text(args.hashes_url)
        count = validate_hashes_text(feed_text)
    except Exception as exc:
        sys.stderr.write(f"ERROR: Feed update failed (last known-good DB preserved): {exc}\n")
        return 1

    if args.dry_run:
        print(f"Dry-run OK: validated {count} hash entries; no files modified.")
        return 0

    # Backup last known-good before swapping
    hashes_path = IOC_DIR / "hashes.sha256"
    backup_path = IOC_DIR / "hashes.sha256.bak"
    shutil.copy2(hashes_path, backup_path)
    try:
        atomic_write(hashes_path, feed_text)
        metadata_path = IOC_DIR / "metadata.json"
        meta = json.loads(metadata_path.read_text(encoding="utf-8"))
        meta["last_updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        meta["mode"] = "feed-updated"
        atomic_write(metadata_path, json.dumps(meta, indent=2) + "\n")
    except Exception as exc:
        shutil.copy2(backup_path, hashes_path)
        sys.stderr.write(f"ERROR: Atomic update failed, restored backup: {exc}\n")
        return 1
    finally:
        if backup_path.exists():
            backup_path.unlink()

    print(f"Updated hashes.sha256 successfully with {count} validated entries.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
