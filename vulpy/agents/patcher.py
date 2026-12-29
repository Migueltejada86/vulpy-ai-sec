"""Agent 3 — Patcher: generates unified diff and secure replacement code."""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from vulpy.llm import LLMClient
from vulpy.models import Finding, FindingCategory, PatchProposal
from vulpy.scanners.secrets import redact_secrets_in_text


def make_unified_diff(original: str, patched: str, file_path: str) -> str:
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
    )
    return redact_secrets_in_text("".join(diff_lines).strip())


def _deterministic_patch(finding: Finding, file_content: str) -> PatchProposal:
    """Apply safe deterministic remediations for well-known Python and SCA patterns."""
    if finding.category == FindingCategory.SCA and finding.package_name:
        target_ver = finding.fixed_versions[0] if finding.fixed_versions else "latest"
        diff = (
            f"--- a/{finding.file_path}\n"
            f"+++ b/{finding.file_path}\n"
            f"@@ -1 +1 @@\n"
            f"-{finding.package_name}=={finding.package_version}\n"
            f"+{finding.package_name}>={target_ver}"
        )
        return PatchProposal(
            diff=diff,
            rationale=f"Upgrade {finding.package_name} to {target_ver} to resolve {finding.cve or finding.rule_id}.",
            source="deterministic",
        )

    if not file_content:
        return PatchProposal(
            rationale="Review and remediate manually following the OWASP/ASVS guidance.",
            source="deterministic",
        )

    lines = file_content.splitlines(keepends=True)
    idx = finding.line - 1
    if not (0 <= idx < len(lines)):
        return PatchProposal(
            rationale="Line out of range for automatic deterministic patch.",
            source="deterministic",
        )

    target_line = lines[idx]
    patched_lines = list(lines)
    rationale = ""

    if "shell=True" in target_line:
        new_line = target_line.replace("shell=True", "shell=False")
        # If first arg is a single variable or string, convert safely using shlex.split when appropriate
        patched_lines[idx] = new_line
        rationale = "Disabled shell=True to prevent OS command injection; pass command arguments as a list."
    elif "yaml.load(" in target_line and "SafeLoader" not in target_line:
        patched_lines[idx] = target_line.replace("yaml.load(", "yaml.safe_load(")
        rationale = "Replaced yaml.load() with yaml.safe_load() to prevent unsafe object deserialization."
    elif "verify=False" in target_line:
        patched_lines[idx] = target_line.replace("verify=False", "verify=True")
        rationale = "Enabled TLS certificate verification (verify=True)."
    elif "debug=True" in target_line:
        patched_lines[idx] = target_line.replace("debug=True", "debug=False")
        rationale = "Disabled Flask/server debug mode (debug=False) for production safety."
    elif "hashlib.md5(" in target_line:
        patched_lines[idx] = target_line.replace("hashlib.md5(", "hashlib.sha256(")
        rationale = "Upgraded weak MD5 hash to SHA-256."
    elif "hashlib.sha1(" in target_line:
        patched_lines[idx] = target_line.replace("hashlib.sha1(", "hashlib.sha256(")
        rationale = "Upgraded weak SHA-1 hash to SHA-256."
    elif "eval(" in target_line:
        patched_lines[idx] = target_line.replace("eval(", "ast.literal_eval(")
        if not any("import ast" in l for l in patched_lines):
            patched_lines.insert(0, "import ast\n")
        rationale = "Replaced eval() with ast.literal_eval() to prevent arbitrary code execution."
    elif finding.category == FindingCategory.SECRET:
        assign_match = re.match(r'^(\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*)["\'].*["\'](.*)$', target_line.rstrip("\n"))
        if assign_match:
            var_name = assign_match.group(1).split("=")[0].strip().upper()
            patched_lines[idx] = f'{assign_match.group(1)}os.environ.get("{var_name}", ""){assign_match.group(2)}\n'
            if not any(re.search(r"^\s*import os\b", l) for l in patched_lines):
                patched_lines.insert(0, "import os\n")
            rationale = f"Removed hardcoded secret and loaded it from environment variable {var_name}."

    patched_content = "".join(patched_lines)
    if patched_content != file_content:
        diff_text = make_unified_diff(file_content, patched_content, finding.file_path)
        if finding.category == FindingCategory.SECRET:
            # Redact raw secret literal on the removed diff line so reports never leak secrets
            diff_text = re.sub(
                r'(^-.*=\s*["\'])([^"\']+)(["\'])',
                r"\1****REDACTED****\3",
                diff_text,
                flags=re.MULTILINE,
            )
        return PatchProposal(
            diff=diff_text,
            patched_code=patched_content,
            rationale=rationale,
            source="deterministic",
        )

    return PatchProposal(
        rationale="Automatic deterministic fix not available for this pattern; configure an LLM provider or apply parameterized/safe API manually.",
        source="deterministic",
    )


def propose_patch(
    finding: Finding,
    target_root: Path,
    llm: LLMClient,
) -> PatchProposal:
    """Generate a secure patch (LLM-first when enabled, deterministic fallback otherwise)."""
    file_path = target_root if target_root.is_file() else (target_root / finding.file_path)
    file_content = ""
    if file_path.exists() and file_path.is_file():
        try:
            file_content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            file_content = ""

    if not llm.enabled or finding.category == FindingCategory.SCA or not file_content:
        return _deterministic_patch(finding, file_content)

    # Guard against huge files blowing up context windows
    if len(file_content) > 12_000:
        return _deterministic_patch(finding, file_content)

    system_prompt = (
        "You are a senior Python Application Security Engineer. "
        "Fix ONLY the reported security vulnerability while preserving existing functionality and style. "
        "Return ONLY valid JSON with keys: "
        '{"patched_code": "<full corrected file content>", "rationale": "<short explanation>"}. '
        "Use only Python standard library or imports already present in the file."
    )
    user_payload = {
        "file_path": finding.file_path,
        "line": finding.line,
        "rule_id": finding.rule_id,
        "cwe": finding.cwe,
        "message": finding.message,
        "file_content": file_content,
    }
    parsed = llm.complete_json("patch", system_prompt, json.dumps(user_payload, ensure_ascii=False))
    if isinstance(parsed, dict) and isinstance(parsed.get("patched_code"), str) and parsed["patched_code"].strip():
        patched_code = parsed["patched_code"]
        diff = make_unified_diff(file_content, patched_code, finding.file_path)
        if diff:
            return PatchProposal(
                diff=diff,
                patched_code=patched_code,
                rationale=str(parsed.get("rationale", "Remediated vulnerability using secure coding pattern.")),
                source="llm",
            )

    return _deterministic_patch(finding, file_content)
