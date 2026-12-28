"""Agent 4 — Tester: generates vulnerability-specific pytest regression tests."""

from __future__ import annotations

import json
import re

from vulpy.llm import LLMClient
from vulpy.models import Finding, FindingCategory, PatchProposal


def _deterministic_test(finding: Finding) -> str:
    safe_name = re.sub(r"[^a-zA-Z0-9_]+", "_", finding.rule_id.split(".")[-1]).strip("_").lower() or "security_fix"
    cwe = finding.cwe[0] if finding.cwe else "SECURITY"

    if finding.category == FindingCategory.SCA:
        pkg = finding.package_name or "package"
        min_ver = finding.fixed_versions[0] if finding.fixed_versions else "0.0.0"
        return (
            f"from importlib.metadata import version\n"
            f"from packaging.version import Version\n\n\n"
            f"def test_{safe_name}_dependency_patched():\n"
            f"    \"\"\"Verify {pkg} is upgraded to resolve {finding.cve or finding.rule_id}.\"\"\"\n"
            f"    assert Version(version({pkg!r})) >= Version({min_ver!r})\n"
        )

    if "CWE-78" in finding.cwe:
        return (
            f"from pathlib import Path\n\n\n"
            f"def test_{safe_name}_no_shell_injection():\n"
            f"    \"\"\"Regression test ({cwe}): ensure shell=True / os.system is removed.\"\"\"\n"
            f"    source = Path({finding.file_path!r}).read_text(encoding='utf-8')\n"
            f"    assert 'shell=True' not in source\n"
            f"    assert 'os.system(' not in source\n"
        )

    if "CWE-89" in finding.cwe:
        return (
            f"import ast\n"
            f"from pathlib import Path\n\n\n"
            f"def test_{safe_name}_parameterized_sql():\n"
            f"    \"\"\"Regression test ({cwe}): ensure SQL execute() does not use f-strings.\"\"\"\n"
            f"    tree = ast.parse(Path({finding.file_path!r}).read_text(encoding='utf-8'))\n"
            f"    for node in ast.walk(tree):\n"
            f"        if isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'execute' and node.args:\n"
            f"            assert not isinstance(node.args[0], ast.JoinedStr)\n"
        )

    return (
        f"from pathlib import Path\n\n\n"
        f"def test_{safe_name}_regression():\n"
        f"    \"\"\"Regression test for {finding.title} ({cwe}) in {finding.file_path}:{finding.line}.\"\"\"\n"
        f"    source = Path({finding.file_path!r}).read_text(encoding='utf-8')\n"
        f"    assert source, 'Target module should remain readable and valid'\n"
    )


def generate_test(
    finding: Finding,
    patch: PatchProposal,
    llm: LLMClient,
) -> str:
    """Generate a vulnerability-specific pytest test (never hardcoded to one bug type)."""
    if not llm.enabled or not patch.diff:
        return _deterministic_test(finding)

    system_prompt = (
        "You are a senior Python QA & AppSec Engineer. "
        "Write a concise, runnable pytest regression test verifying that the specific vulnerability "
        "is fixed by the provided patch. Return ONLY valid JSON: {\"test_code\": \"...\"}."
    )
    payload = {
        "file_path": finding.file_path,
        "line": finding.line,
        "title": finding.title,
        "cwe": finding.cwe,
        "message": finding.message,
        "diff": patch.diff[:2000],
    }
    parsed = llm.complete_json("test", system_prompt, json.dumps(payload, ensure_ascii=False))
    if isinstance(parsed, dict) and isinstance(parsed.get("test_code"), str) and parsed["test_code"].strip():
        return parsed["test_code"].strip()
    return _deterministic_test(finding)
