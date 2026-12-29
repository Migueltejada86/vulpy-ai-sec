"""Safe verified auto-fixer: applies sandbox-verified patches and optionally opens a GitHub PR."""

from __future__ import annotations

import ast
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from vulpy.agents.patcher import _deterministic_patch
from vulpy.agents.verifier import verify_patch
from vulpy.models import EnrichedFinding, PatchProposal, ScanReport


@dataclass
class AppliedFix:
    file_path: str
    rule_id: str
    title: str
    line: int
    rationale: str


@dataclass
class FixExecutionResult:
    applied_fixes: list[AppliedFix] = field(default_factory=list)
    skipped_findings: list[str] = field(default_factory=list)
    modified_files: list[Path] = field(default_factory=list)
    pr_url: str = ""
    warnings: list[str] = field(default_factory=list)


def _is_verified(patch: PatchProposal | None) -> bool:
    return bool(
        patch
        and patch.patched_code
        and patch.verification.applied
        and patch.verification.syntax_valid
        and patch.verification.sast_clean is True
    )


def apply_verified_fixes(
    report: ScanReport,
    target_root: Path,
    dry_run: bool = True,
) -> FixExecutionResult:
    """Apply only sandbox-verified patches safely (sequentially per file to avoid clobbering)."""
    result = FixExecutionResult()
    by_file: dict[str, list[EnrichedFinding]] = {}
    for ef in report.findings:
        if _is_verified(ef.patch):
            by_file.setdefault(ef.finding.file_path, []).append(ef)
        else:
            result.skipped_findings.append(
                f"{ef.finding.file_path}:{ef.finding.line} ({ef.finding.rule_id}) — no verified patch"
            )

    for rel_path, items in by_file.items():
        abs_path = target_root if target_root.is_file() else (target_root / rel_path)
        if not abs_path.exists() or not abs_path.is_file():
            result.warnings.append(f"Skipped missing file: {abs_path}")
            continue

        try:
            current_content = abs_path.read_text(encoding="utf-8")
        except OSError as exc:
            result.warnings.append(f"Could not read {abs_path}: {exc}")
            continue

        file_applied: list[AppliedFix] = []
        # Sort bottom-to-top so line numbers remain stable when lines are inserted (e.g. imports)
        sorted_items = sorted(items, key=lambda ef: -ef.finding.line)

        if len(sorted_items) == 1:
            ef = sorted_items[0]
            assert ef.patch is not None
            candidate = ef.patch.patched_code
            if candidate and candidate != current_content:
                current_content = candidate
                file_applied.append(
                    AppliedFix(
                        file_path=rel_path,
                        rule_id=ef.finding.rule_id,
                        title=ef.finding.title,
                        line=ef.finding.line,
                        rationale=ef.patch.rationale,
                    )
                )
        else:
            for ef in sorted_items:
                # Re-apply deterministic patch against evolving content when available
                step_patch = _deterministic_patch(ef.finding, current_content)
                if not step_patch.patched_code and ef.patch and ef.patch.source == "llm":
                    step_patch = ef.patch
                if not step_patch.patched_code or step_patch.patched_code == current_content:
                    result.skipped_findings.append(
                        f"{rel_path}:{ef.finding.line} ({ef.finding.rule_id}) — skipped multi-fix conflict"
                    )
                    continue
                ver = verify_patch(ef.finding, step_patch)
                if ver.syntax_valid and ver.sast_clean is True:
                    current_content = step_patch.patched_code
                    file_applied.append(
                        AppliedFix(
                            file_path=rel_path,
                            rule_id=ef.finding.rule_id,
                            title=ef.finding.title,
                            line=ef.finding.line,
                            rationale=step_patch.rationale,
                        )
                    )
                else:
                    result.skipped_findings.append(
                        f"{rel_path}:{ef.finding.line} ({ef.finding.rule_id}) — re-verification failed"
                    )

        if not file_applied:
            continue

        if abs_path.suffix == ".py":
            try:
                ast.parse(current_content)
            except SyntaxError as exc:
                result.warnings.append(f"Aborted write for {rel_path}: final syntax invalid ({exc})")
                continue

        if not dry_run:
            abs_path.write_text(current_content, encoding="utf-8")
        result.modified_files.append(abs_path)
        result.applied_fixes.extend(file_applied)

    return result


def create_autofix_pr(
    repo_root: Path,
    fix_result: FixExecutionResult,
    base_branch: str = "main",
) -> tuple[str, list[str]]:
    """Create a branch, commit applied verified fixes, push, and open a GitHub PR via gh CLI."""
    warnings: list[str] = []
    if not fix_result.modified_files:
        return "", ["No modified files to commit for PR creation."]

    git_bin = shutil.which("git")
    gh_bin = shutil.which("gh")
    if not git_bin:
        return "", ["git binary not found on PATH."]
    if not gh_bin:
        return "", ["gh CLI not found on PATH; commit created locally only if git succeeds."]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    branch_name = f"vulpy/security-autofix-{stamp}"

    try:
        subprocess.run([git_bin, "checkout", "-b", branch_name], cwd=repo_root, check=True, capture_output=True, text=True)
        rel_files = [str(p.resolve().relative_to(repo_root.resolve())) for p in fix_result.modified_files]
        subprocess.run([git_bin, "add", *rel_files], cwd=repo_root, check=True, capture_output=True, text=True)

        commit_msg = f"fix(security): apply {len(fix_result.applied_fixes)} Vulpy verified auto-fix(es)"
        subprocess.run([git_bin, "commit", "-m", commit_msg], cwd=repo_root, check=True, capture_output=True, text=True)
        subprocess.run([git_bin, "push", "-u", "origin", branch_name], cwd=repo_root, check=True, capture_output=True, text=True)

        rows = "\n".join(
            f"| `{fx.file_path}:{fx.line}` | `{fx.rule_id}` | {fx.rationale} |"
            for fx in fix_result.applied_fixes
        )
        pr_body = (
            "## 🛡️ Vulpy Verified Security Auto-Fixes\n\n"
            "All patches below passed automated sandbox syntax & SAST re-scan verification before being committed.\n\n"
            "| Location | Rule | Remediation |\n"
            "| --- | --- | --- |\n"
            f"{rows}\n\n"
            "---\n*Generated automatically by `vulpy fix --apply --create-pr`*"
        )
        pr_proc = subprocess.run(
            [
                gh_bin,
                "pr",
                "create",
                "--base",
                base_branch,
                "--head",
                branch_name,
                "--title",
                f"fix(security): {len(fix_result.applied_fixes)} verified Vulpy auto-fixes",
                "--body",
                pr_body,
            ],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        return pr_proc.stdout.strip(), warnings
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        warnings.append(f"Auto-PR creation failed: {err}")
        return "", warnings
