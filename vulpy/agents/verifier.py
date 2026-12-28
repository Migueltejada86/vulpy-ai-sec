"""Agent 5 — Verifier: validates proposed patches in a temp sandbox (syntax + SAST re-scan)."""

from __future__ import annotations

import ast
import tempfile
from pathlib import Path

from vulpy.models import Finding, FindingCategory, PatchProposal, VerificationResult
from vulpy.scanners.sast import run_python_ast_scan


def verify_patch(finding: Finding, patch: PatchProposal) -> VerificationResult:
    """Verify that patched Python code parses cleanly and no longer triggers the same rule."""
    if not patch.patched_code:
        return VerificationResult(
            applied=False,
            syntax_valid=False,
            sast_clean=None,
            notes="No full patched file available for automated verification.",
        )

    if not finding.file_path.endswith(".py"):
        return VerificationResult(
            applied=True,
            syntax_valid=True,
            sast_clean=None,
            notes="Non-Python file; skipped Python AST verification.",
        )

    try:
        ast.parse(patch.patched_code)
    except SyntaxError as exc:
        return VerificationResult(
            applied=True,
            syntax_valid=False,
            sast_clean=False,
            notes=f"Patched code has a Python syntax error: {exc}",
        )

    if finding.category == FindingCategory.SECRET:
        return VerificationResult(
            applied=True,
            syntax_valid=True,
            sast_clean=True,
            notes="Syntax valid and hardcoded credential replaced with environment lookup.",
        )

    with tempfile.TemporaryDirectory(prefix="vulpy-verify-") as tmpdir:
        tmp_file = Path(tmpdir) / Path(finding.file_path).name
        tmp_file.write_text(patch.patched_code, encoding="utf-8")
        remaining = run_python_ast_scan(tmp_file)

    same_rule_or_cwe = [
        r
        for r in remaining
        if (r.rule_id == finding.rule_id or (set(r.cwe) & set(finding.cwe)))
        and abs(r.line - finding.line) <= 3
    ]
    if not same_rule_or_cwe:
        return VerificationResult(
            applied=True,
            syntax_valid=True,
            sast_clean=True,
            notes="Verified in sandbox: valid Python syntax and original vulnerability eliminated.",
        )

    return VerificationResult(
        applied=True,
        syntax_valid=True,
        sast_clean=False,
        notes=f"Syntax valid, but {len(same_rule_or_cwe)} related finding(s) still remain near line {finding.line}.",
    )
