"""Tests for Security Score, white-label HTML audit report, and verified Auto-Fixer."""

from pathlib import Path

from click.testing import CliRunner

from vulpy.agents.redteam import calculate_security_score
from vulpy.cli import cli
from vulpy.config import VulpyConfig
from vulpy.fixer import apply_verified_fixes
from vulpy.models import AuditMetadata
from vulpy.pipeline import run_pipeline
from vulpy.reporters.html import render_html


def test_security_score_and_white_label_html(tmp_path: Path):
    sample = tmp_path / "app.py"
    sample.write_text(
        "import subprocess, hashlib\n"
        "API_SECRET_KEY = 'prod_real_secret_value_123456'\n"
        "def run(cmd):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    return hashlib.md5(b'x').hexdigest()\n",
        encoding="utf-8",
    )

    cfg = VulpyConfig(
        target_path=tmp_path,
        enable_llm=False,
        provider="none",
        enable_sca=False,
        enable_sbom=False,
        audit_meta=AuditMetadata(
            brand_name="Miguel Tejada AppSec",
            client_name="Fintech Demo SA",
            auditor_name="Miguel Tejada",
            contact_email="migueltejada.86.arg@gmail.com",
            website="https://migueltejada.dev",
        ),
    )
    report = run_pipeline(cfg)
    assert report.security_score.score < 100
    assert report.security_score.grade in {"B", "C", "D", "F"}
    assert report.security_score.hours_saved_by_autofix > 0

    html = render_html(report)
    assert "Miguel Tejada AppSec" in html
    assert "Fintech Demo SA" in html
    assert "OWASP Top 10 &amp; ASVS 4.0 Compliance Summary" in html
    assert "migueltejada.dev" in html
    assert "prod_real_secret_value_123456" not in html


def test_clean_code_gets_grade_a():
    score = calculate_security_score([])
    assert score.score == 100
    assert score.grade == "A"
    assert score.risk_level == "LOW"


def test_fixer_dry_run_and_apply_multiple_vulns_in_same_file(tmp_path: Path):
    target = tmp_path / "service.py"
    original = (
        "import subprocess\n"
        "import hashlib\n"
        "import yaml\n\n"
        "def run(cmd, raw):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    yaml.load(raw)\n"
        "    return hashlib.md5(b'abc').hexdigest()\n"
    )
    target.write_text(original, encoding="utf-8")

    cfg = VulpyConfig(
        target_path=tmp_path,
        enable_llm=False,
        provider="none",
        enable_sca=False,
        enable_sbom=False,
    )
    report = run_pipeline(cfg)

    # Dry-run must NOT modify disk
    dry = apply_verified_fixes(report, target_root=tmp_path, dry_run=True)
    assert len(dry.applied_fixes) == 3
    assert target.read_text(encoding="utf-8") == original

    # Apply must cleanly fix all 3 vulnerabilities and pass re-scan with 0 findings
    applied = apply_verified_fixes(report, target_root=tmp_path, dry_run=False)
    assert len(applied.applied_fixes) == 3
    new_content = target.read_text(encoding="utf-8")
    assert "shell=False" in new_content
    assert "yaml.safe_load(raw)" in new_content
    assert "hashlib.sha256" in new_content

    rescan = run_pipeline(cfg)
    assert rescan.summary.total_findings == 0
    assert rescan.gate.status == "PASS"
    assert rescan.security_score.grade == "A"


def test_cli_fix_command_dry_run_and_apply(tmp_path: Path):
    f = tmp_path / "cmd.py"
    f.write_text("import subprocess\nsubprocess.run('ls', shell=True)\n", encoding="utf-8")
    runner = CliRunner()

    res_dry = runner.invoke(cli, ["fix", str(tmp_path), "--no-llm"])
    assert res_dry.exit_code == 0
    assert "DRY-RUN" in res_dry.output
    assert "shell=True" in f.read_text(encoding="utf-8")

    res_apply = runner.invoke(cli, ["fix", str(tmp_path), "--no-llm", "--apply"])
    assert res_apply.exit_code == 0
    assert "APPLIED" in res_apply.output
    assert "shell=False" in f.read_text(encoding="utf-8")
