"""Utility helpers for binary detection, entropy, hashing, and git access."""

from __future__ import annotations

import hashlib
import math
import os
import subprocess
from collections import Counter
from pathlib import Path
from typing import Iterable

from .models import ScanTarget

TEXT_EXTENSIONS = {
    ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx",
    ".py", ".pyi", ".json", ".jsonc", ".yaml", ".yml",
    ".sh", ".bash", ".zsh", ".fish", ".html", ".htm",
    ".css", ".scss", ".sass", ".less", ".md", ".txt",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".svg",
    ".xml", ".sql", ".graphql", ".gql", ".gitignore",
    ".gitattributes", ".editorconfig", ".npmrc", ".pypirc",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".hta",
}

BINARY_ASSET_EXTENSIONS = {
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp",
    ".bmp", ".tiff", ".pdf", ".zip", ".tar", ".gz",
}

SOURCE_CODE_EXTENSIONS = {
    ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx",
    ".py", ".sh", ".bash", ".zsh",
}


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes | str) -> float:
    """Compute Shannon entropy in bits per symbol."""
    if not data:
        return 0.0
    if isinstance(data, str):
        sample = data.encode("utf-8", errors="ignore")
    else:
        sample = data
    if not sample:
        return 0.0
    counts = Counter(sample)
    length = len(sample)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_binary_bytes(data: bytes) -> bool:
    """Heuristic matching Git's binary check: NUL byte or high control ratio."""
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    # Check ratio of non-text control bytes (excluding tab, LF, CR, FF, ESC)
    control = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13, 27))
    return (control / len(sample)) > 0.15


def decode_text(data: bytes) -> str:
    """Safely decode text bytes, normalizing CRLF and stripping UTF-8 BOM."""
    text = data.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


def find_line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def is_self_excluded(path: str, self_exclusion_paths: Iterable[str]) -> bool:
    norm = path.replace("\\", "/").lstrip("./")
    for prefix in self_exclusion_paths:
        p = prefix.replace("\\", "/").lstrip("./")
        if p.endswith("/") and norm.startswith(p):
            return True
        if norm == p:
            return True
    return False


def is_in_excluded_dir(path: str, excluded_dirs: Iterable[str]) -> bool:
    parts = set(path.replace("\\", "/").split("/")[:-1])
    return any(d in parts for d in excluded_dirs)


def build_scan_target(
    path: str,
    data: bytes,
    mode: str = "100644",
    status: str = "M",
) -> ScanTarget:
    is_symlink = mode == "120000"
    symlink_target = decode_text(data).strip() if is_symlink else None
    is_binary = False if is_symlink else is_binary_bytes(data)
    text = "" if (is_binary or is_symlink) else decode_text(data)
    return ScanTarget(
        path=path.replace("\\", "/"),
        data=data,
        mode=mode,
        status=status,
        is_symlink=is_symlink,
        symlink_target=symlink_target,
        is_binary=is_binary,
        text=text,
        sha256=compute_sha256(data),
        size=len(data),
    )


def _run_git(args: list[str], cwd: Path) -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {err}")
    return proc.stdout


def collect_staged_targets(repo_root: Path) -> tuple[list[ScanTarget], int]:
    """Collect exact staged blob contents using git diff --cached -z.

    Handles filenames with spaces, renames, deletions, and partial staging.
    Never reads unstaged working-tree edits.
    """
    raw = _run_git(["diff", "--cached", "--raw", "-z"], repo_root)
    if not raw:
        return [], 0

    parts = raw.split(b"\x00")
    targets: list[ScanTarget] = []
    skipped = 0
    i = 0
    while i < len(parts):
        entry = parts[i]
        if not entry:
            i += 1
            continue
        meta = entry.decode("utf-8", errors="surrogateescape")
        # Format: :<oldmode> <newmode> <oldsha> <newsha> <status>
        if not meta.startswith(":"):
            i += 1
            continue
        fields = meta[1:].split()
        if len(fields) < 5:
            i += 1
            continue
        new_mode = fields[1]
        status = fields[4]
        i += 1
        if status.startswith(("R", "C")):
            # Two paths follow: old_path, new_path
            if i + 1 >= len(parts):
                break
            path = parts[i + 1].decode("utf-8", errors="surrogateescape")
            i += 2
        else:
            if i >= len(parts):
                break
            path = parts[i].decode("utf-8", errors="surrogateescape")
            i += 1

        # Deleted files have no staged content to scan
        if status.startswith("D"):
            skipped += 1
            continue

        # Submodule gitlink
        if new_mode == "160000":
            skipped += 1
            continue

        blob = _run_git(["show", f":{path}"], repo_root)
        targets.append(build_scan_target(path=path, data=blob, mode=new_mode, status=status[0]))

    return targets, skipped


def collect_repo_targets(repo_root: Path, excluded_dirs: Iterable[str]) -> tuple[list[ScanTarget], int]:
    """Collect tracked/working-tree files for full repository scan (CI / manual)."""
    targets: list[ScanTarget] = []
    skipped = 0
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in excluded_dirs and d != ".git"]
        for name in sorted(files):
            full = Path(root) / name
            rel = full.relative_to(repo_root).as_posix()
            try:
                if full.is_symlink():
                    link_target = os.readlink(full)
                    targets.append(
                        build_scan_target(rel, link_target.encode("utf-8", errors="replace"), mode="120000", status="A")
                    )
                    continue
                stat = full.stat()
                mode = "100755" if (stat.st_mode & 0o111) else "100644"
                data = full.read_bytes()
                targets.append(build_scan_target(rel, data, mode=mode, status="A"))
            except OSError:
                skipped += 1
    return targets, skipped


def collect_path_targets(target_path: Path, excluded_dirs: Iterable[str]) -> tuple[list[ScanTarget], int]:
    if target_path.is_file() or target_path.is_symlink():
        if target_path.is_symlink():
            link_target = os.readlink(target_path)
            return [build_scan_target(target_path.name, link_target.encode("utf-8", errors="replace"), mode="120000")], 0
        stat = target_path.stat()
        mode = "100755" if (stat.st_mode & 0o111) else "100644"
        return [build_scan_target(target_path.name, target_path.read_bytes(), mode=mode)], 0
    return collect_repo_targets(target_path, excluded_dirs)
