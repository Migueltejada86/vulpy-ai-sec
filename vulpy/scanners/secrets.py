"""Deterministic secrets scanner with automatic redaction and smart test-fixture filtering."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from vulpy.asvs import lookup_asvs_for_cwes, lookup_owasp_for_cwes
from vulpy.config import VulpyConfig
from vulpy.models import Finding, FindingCategory, Severity

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity]] = [
    (
        "vulpy.secret.aws-access-key",
        "Hardcoded AWS Access Key ID",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        Severity.CRITICAL,
    ),
    (
        "vulpy.secret.github-token",
        "Hardcoded GitHub Personal Access Token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{24,})\b"),
        Severity.CRITICAL,
    ),
    (
        "vulpy.secret.groq-api-key",
        "Hardcoded Groq API Key",
        re.compile(r"\b(gsk_[A-Za-z0-9]{20,})\b"),
        Severity.CRITICAL,
    ),
    (
        "vulpy.secret.openai-api-key",
        "Hardcoded OpenAI API Key",
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b"),
        Severity.CRITICAL,
    ),
    (
        "vulpy.secret.private-key",
        "Private Key Committed in Repository",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
        Severity.CRITICAL,
    ),
    (
        "vulpy.secret.generic-credential",
        "Hardcoded Password or API Secret",
        re.compile(
            r"""(?i)\b[A-Za-z0-9_]*(?:api_key|secret_key|password|passwd|db_password|access_token)\s*=\s*["']([^"'\s]{8,})["']"""
        ),
        Severity.HIGH,
    ),
]

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".env", ".sh", ".rb", ".go", ".java", ".php",
}

PLACEHOLDER_MARKERS = (
    "example", "placeholder", "changeme", "your_", "dummy", "test_", "fake", "xxxx", "<", "${",
)

TEST_DIR_NAMES = {"tests", "test", "__tests__", "fixtures", "mocks"}


def _is_test_file(rel_path: str) -> bool:
    p = Path(rel_path)
    parts_low = {part.lower() for part in p.parts}
    if parts_low & TEST_DIR_NAMES:
        return True
    name_low = p.name.lower()
    return (
        name_low.startswith("test_")
        or name_low.endswith("_test.py")
        or ".test." in name_low
        or ".spec." in name_low
    )


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-2:]}"


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def redact_secrets_in_text(text: str) -> str:
    """Redact any secret pattern matches inside arbitrary text (e.g. unified diffs)."""
    if not text:
        return text
    redacted_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        out = line
        for rule_id, _title, pattern, _sev in SECRET_PATTERNS:
            for match in pattern.finditer(out):
                val = match.group(1)
                if rule_id == "vulpy.secret.generic-credential" and _is_placeholder(val):
                    continue
                out = out.replace(val, "****REDACTED****")
        redacted_lines.append(out)
    return "".join(redacted_lines)


def run_secrets_scan(config: VulpyConfig) -> tuple[list[Finding], list[str]]:
    if not config.enable_secrets:
        return [], []

    target = config.target_path
    excluded = set(config.exclude_dirs)
    files: list[Path]
    if target.is_file():
        files = [target]
    else:
        files = [
            p
            for p in target.rglob("*")
            if p.is_file()
            and not any(part in excluded for part in p.parts)
            and (p.suffix.lower() in TEXT_EXTENSIONS or p.name.startswith(".env"))
            and p.name != ".env.example"
        ]

    findings: list[Finding] = []
    for path in sorted(files):
        try:
            if path.stat().st_size > 1_000_000:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        try:
            rel_path = str(path.resolve().relative_to(target.resolve() if target.is_dir() else target.resolve().parent))
        except Exception:
            rel_path = str(path)

        in_test_file = _is_test_file(rel_path)

        for idx, line_text in enumerate(lines, start=1):
            stripped = line_text.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule_id, title, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(line_text)
                if not match:
                    continue
                secret_val = match.group(1)
                if rule_id == "vulpy.secret.generic-credential":
                    if _is_placeholder(secret_val):
                        continue
                    # Skip generic test-fixture credentials unless explicitly requested;
                    # real high-entropy provider keys (AWS/GitHub/Groq/OpenAI/Private Key) ALWAYS alert.
                    if in_test_file and not config.include_test_secrets:
                        continue
                redacted_line = line_text.replace(secret_val, _redact(secret_val))
                fid = hashlib.sha256(f"secret|{rule_id}|{rel_path}|{idx}".encode()).hexdigest()[:12]
                cwes = ["CWE-798"]
                findings.append(
                    Finding(
                        id=fid,
                        category=FindingCategory.SECRET,
                        tool="vulpy-secrets",
                        rule_id=rule_id,
                        title=title,
                        message=f"{title} detected in source code. Move secrets to environment variables or a secret manager.",
                        severity=severity,
                        file_path=rel_path,
                        line=idx,
                        end_line=idx,
                        code_snippet=f"{idx}: {redacted_line.strip()}",
                        cwe=cwes,
                        owasp=lookup_owasp_for_cwes(cwes),
                        asvs_controls=lookup_asvs_for_cwes(cwes),
                    )
                )
                break  # one finding per line

    return findings, []
