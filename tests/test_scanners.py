"""Tests for SAST (AST + Semgrep), Secrets redaction, and SBOM parsing."""

from pathlib import Path

from vulpy.config import VulpyConfig
from vulpy.scanners.sast import run_python_ast_scan
from vulpy.scanners.sca import _parse_requirements_components
from vulpy.scanners.secrets import run_secrets_scan


def test_python_ast_scanner_detects_common_vulns(tmp_path: Path):
    sample = tmp_path / "vuln.py"
    sample.write_text(
        "import subprocess, os, hashlib, yaml\n"
        "def f(cmd, user, data):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    os.system(cmd)\n"
        "    eval(user)\n"
        "    yaml.load(data)\n"
        "    hashlib.md5(b'abc')\n",
        encoding="utf-8",
    )
    findings = run_python_ast_scan(sample)
    cwes = {c for f in findings for c in f.cwe}
    assert "CWE-78" in cwes
    assert "CWE-95" in cwes
    assert "CWE-502" in cwes
    assert "CWE-328" in cwes
    assert all(f.owasp for f in findings)


def test_secrets_scanner_detects_and_redacts(tmp_path: Path):
    sample = tmp_path / "settings.py"
    raw_secret = "super_real_production_secret_998877"
    sample.write_text(f'API_KEY = "{raw_secret}"\n', encoding="utf-8")

    cfg = VulpyConfig(target_path=tmp_path, enable_llm=False)
    findings, _ = run_secrets_scan(cfg)
    assert len(findings) == 1
    assert raw_secret not in findings[0].code_snippet
    assert "****" in findings[0].code_snippet


def test_secrets_scanner_ignores_placeholders(tmp_path: Path):
    sample = tmp_path / "settings.py"
    sample.write_text('API_KEY = "your_placeholder_key_here"\n', encoding="utf-8")

    cfg = VulpyConfig(target_path=tmp_path, enable_llm=False)
    findings, _ = run_secrets_scan(cfg)
    assert findings == []


def test_requirements_sbom_parser(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("pydantic>=2.0\nclick==8.1.8  # cli\n# comment\n", encoding="utf-8")
    comps = _parse_requirements_components([req])
    names = {c.name for c in comps}
    assert names == {"pydantic", "click"}
