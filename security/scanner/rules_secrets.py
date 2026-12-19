"""Secret detection & repository hygiene checks with strict redaction."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from .models import Finding, ScanTarget, Severity, redact_secret
from .utils import find_line_number

SECRET_PATTERNS: list[tuple[str, Severity, str, str]] = [
    (
        "SEC-PRIVKEY",
        Severity.CRITICAL,
        "Private Key Exposure",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
    ),
    (
        "SEC-AWS-KEY",
        Severity.CRITICAL,
        "AWS Access Key ID",
        r"\bAKIA[0-9A-Z]{16}\b",
    ),
    (
        "SEC-GITHUB-TOKEN",
        Severity.CRITICAL,
        "GitHub Token",
        r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b",
    ),
    (
        "SEC-GITHUB-FINE-PAT",
        Severity.CRITICAL,
        "GitHub Fine-Grained Token",
        r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    ),
    (
        "SEC-NPM-TOKEN",
        Severity.CRITICAL,
        "npm Access Token",
        r"\bnpm_[A-Za-z0-9]{36}\b",
    ),
    (
        "SEC-SLACK-TOKEN",
        Severity.CRITICAL,
        "Slack Token",
        r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
    ),
    (
        "SEC-OPENAI-KEY",
        Severity.CRITICAL,
        "Secret API Key (sk-...)",
        r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b",
    ),
    (
        "SEC-GOOGLE-KEY",
        Severity.HIGH,
        "Google API Key",
        r"\bAIza[0-9A-Za-z\-_]{35}\b",
    ),
    (
        "SEC-DB-CRED-URL",
        Severity.HIGH,
        "Database URL With Credentials",
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"`]+:[^@\s'\"`]{4,}@[^\s'\"`]+",
    ),
    (
        "SEC-JWT-SECRET-ASSIGN",
        Severity.HIGH,
        "Hardcoded JWT / Signing Secret",
        r"(?i)\b(?:JWT_SECRET|SESSION_SECRET|SUPABASE_SERVICE_ROLE_KEY|PRIVATE_KEY)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{16,}['\"]",
    ),
]

SENSITIVE_FILENAMES = {
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "credentials.json",
    "serviceaccountkey.json",
}

SENSITIVE_SYMLINK_TARGETS = (
    "/etc/passwd",
    "/etc/shadow",
    "~/.ssh",
    ".ssh/",
    ".aws/",
    ".env",
    "/root/",
)


def scan_secrets_and_hygiene(target: ScanTarget, policy: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name_lower = PurePosixPath(target.path).name.lower()
    path_lower = target.path.lower()

    # 1. Symlink targeting sensitive locations
    if target.is_symlink and target.symlink_target:
        link_lower = target.symlink_target.lower()
        if any(s in link_lower for s in SENSITIVE_SYMLINK_TARGETS) or target.symlink_target.startswith("/"):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.HIGH,
                    category="Suspicious Symlink",
                    rule_id="HYG-SYMLINK",
                    message=f"Symlink points to sensitive or absolute path ({target.symlink_target}).",
                    hint="Replace absolute or sensitive symlinks with safe repository-relative files.",
                )
            )
        return findings

    # 2. .env file exposure (except approved examples)
    approved_envs = {e.lower() for e in policy.get("approved_env_examples", [])}
    if (name_lower == ".env" or name_lower.startswith(".env.")) and name_lower not in approved_envs:
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="Environment File Exposure",
                rule_id="SEC-ENV-FILE",
                message="Environment file may contain live secrets and must not be committed.",
                hint=f'Unstage with `git restore --staged "{target.path}"` and add it to .gitignore.',
            )
        )

    # 3. Sensitive credential filenames / key extensions
    if name_lower in SENSITIVE_FILENAMES or name_lower.endswith((".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")):
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.CRITICAL,
                category="Sensitive Credential File",
                rule_id="SEC-CRED-FILE",
                message=f'Sensitive credential or key file "{PurePosixPath(target.path).name}" staged.',
                hint="Remove this file from git and rotate any credentials it contained.",
            )
        )

    # 4. Large file warning
    large_warn = int(policy.get("large_file_warn_bytes", 5 * 1024 * 1024))
    if target.size > large_warn:
        size_mb = target.size / (1024 * 1024)
        findings.append(
            Finding(
                file=target.path,
                severity=Severity.LOW,
                category="Large Staged File",
                rule_id="HYG-LARGE-FILE",
                message=f"File is {size_mb:.1f} MB (> {large_warn // (1024 * 1024)} MB).",
                hint="Confirm this large file belongs in git history.",
            )
        )

    # 5. Unexpected hidden dotfile warning
    allowed_dotfiles = {d.lower() for d in policy.get("allowed_dotfiles", [])}
    if name_lower.startswith(".") and name_lower not in allowed_dotfiles and not name_lower.startswith(".env"):
        if not path_lower.startswith((".github/", ".githooks/", ".vscode/")):
            findings.append(
                Finding(
                    file=target.path,
                    severity=Severity.LOW,
                    category="Unexpected Hidden File",
                    rule_id="HYG-DOTFILE",
                    message="Hidden dotfile staged; confirm it is an expected project configuration.",
                    hint="Remove if unintended or add to allowed_dotfiles in security/config/policy.json.",
                )
            )

    # 6. Content secret scanning (always redact matched values!)
    if target.is_binary or not target.text:
        return findings

    text = target.text
    for rule_id, severity, category, pattern in SECRET_PATTERNS:
        for match in re.finditer(pattern, text):
            raw_val = match.group(0)
            # Ignore obvious placeholder values in example env files
            if name_lower in approved_envs and re.search(r"(example|your_|changeme|placeholder|xxxx)", raw_val, re.IGNORECASE):
                continue
            findings.append(
                Finding(
                    file=target.path,
                    severity=severity,
                    category=category,
                    rule_id=rule_id,
                    message=f"Potential {category.lower()} detected (value redacted).",
                    hint="Remove the secret, rotate/revoke it immediately, and use environment variables.",
                    line=find_line_number(text, match.start()),
                    evidence=redact_secret(raw_val),
                )
            )
            break  # Report once per rule per file to keep output readable

    return findings
