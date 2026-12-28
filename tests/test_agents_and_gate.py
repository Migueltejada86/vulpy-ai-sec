"""Tests for patch generation, sandbox verification, triage deduplication, and security gate."""

from pathlib import Path

from vulpy.agents.patcher import propose_patch
from vulpy.agents.redteam import evaluate_gate
from vulpy.agents.triage import deduplicate_findings
from vulpy.agents.verifier import verify_patch
from vulpy.config import VulpyConfig
from vulpy.llm import LLMClient
from vulpy.models import EnrichedFinding, Finding, FindingCategory, Severity


def test_patcher_and_verifier_fix_shell_true(tmp_path: Path):
    vuln_file = tmp_path / "cmd.py"
    vuln_file.write_text(
        "import subprocess\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    finding = Finding(
        id="abc123",
        category=FindingCategory.SAST,
        tool="vulpy-ast",
        rule_id="vulpy.python.command-injection-subprocess-shell",
        title="Command Injection",
        message="shell=True detected",
        severity=Severity.HIGH,
        file_path="cmd.py",
        line=4,
        cwe=["CWE-78"],
    )
    llm = LLMClient(VulpyConfig(target_path=tmp_path, enable_llm=False, provider="none"))
    patch = propose_patch(finding, target_root=tmp_path, llm=llm)
    assert "-    return subprocess.run(cmd, shell=True)" in patch.diff
    assert "+    return subprocess.run(cmd, shell=False)" in patch.diff

    verification = verify_patch(finding, patch)
    assert verification.applied is True
    assert verification.syntax_valid is True
    assert verification.sast_clean is True


def test_deduplication_keeps_highest_severity():
    f1 = Finding(
        id="1",
        category=FindingCategory.SAST,
        tool="semgrep",
        rule_id="r1",
        title="Cmd Inj",
        message="m",
        severity=Severity.MEDIUM,
        file_path="a.py",
        line=10,
        cwe=["CWE-78"],
    )
    f2 = f1.model_copy(update={"id": "2", "tool": "vulpy-ast", "severity": Severity.HIGH})
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    assert deduped[0].severity == Severity.HIGH


def test_gate_is_deterministic_on_severity():
    low_finding = EnrichedFinding(
        finding=Finding(
            id="l1",
            category=FindingCategory.SAST,
            tool="vulpy-ast",
            rule_id="r",
            title="Weak Hash",
            message="md5",
            severity=Severity.MEDIUM,
            file_path="a.py",
            line=1,
        )
    )
    assert evaluate_gate([low_finding], fail_on=Severity.HIGH).status == "PASS"
    assert evaluate_gate([low_finding], fail_on=Severity.MEDIUM).status == "FAIL"


def test_secret_patch_diff_redacts_raw_value(tmp_path: Path):
    raw_secret = "prod_live_token_9988776655"
    cfg_file = tmp_path / "cfg.py"
    cfg_file.write_text(f'API_SECRET_KEY = "{raw_secret}"\n', encoding="utf-8")

    finding = Finding(
        id="sec1",
        category=FindingCategory.SECRET,
        tool="vulpy-secrets",
        rule_id="vulpy.secret.generic-credential",
        title="Hardcoded Secret",
        message="Secret detected",
        severity=Severity.HIGH,
        file_path="cfg.py",
        line=1,
        cwe=["CWE-798"],
    )
    llm = LLMClient(VulpyConfig(target_path=tmp_path, enable_llm=False, provider="none"))
    patch = propose_patch(finding, target_root=tmp_path, llm=llm)
    assert raw_secret not in patch.diff
    assert "****REDACTED****" in patch.diff
    assert 'os.environ.get("API_SECRET_KEY", "")' in patch.patched_code

