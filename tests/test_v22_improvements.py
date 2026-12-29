"""Tests for Vulpy v2.2 improvements: multiline dedup, grouped SCA effort, npm SCA/SBOM, test secrets."""

import json
from pathlib import Path

from vulpy.agents.redteam import calculate_security_score
from vulpy.agents.triage import deduplicate_findings
from vulpy.config import VulpyConfig
from vulpy.models import ASVSControl, EnrichedFinding, Finding, FindingCategory, Severity
from vulpy.scanners.sca import _parse_npm_audit_json, _parse_package_json_components
from vulpy.scanners.secrets import run_secrets_scan


def test_multiline_deduplication_merges_nearby_rules_same_cwe():
    f1 = Finding(
        id="a",
        category=FindingCategory.SAST,
        tool="semgrep",
        rule_id="vulpy.python.command-injection-subprocess-shell",
        title="Subprocess Shell",
        message="shell=True",
        severity=Severity.HIGH,
        file_path="agents/tools/shell.py",
        line=87,
        end_line=87,
        cwe=["CWE-78"],
        asvs_controls=[ASVSControl(item="V5.3.8", section="Validation", description="OS cmd", levels=["L1"])],
    )
    f2 = Finding(
        id="b",
        category=FindingCategory.SAST,
        tool="semgrep",
        rule_id="python.lang.security.audit.subprocess-shell-true",
        title="Subprocess Shell True",
        message="shell=True",
        severity=Severity.HIGH,
        file_path="agents/tools/shell.py",
        line=89,
        end_line=89,
        cwe=["CWE-78"],
        asvs_controls=[ASVSControl(item="V12.3.5", section="Files", description="Cmd", levels=["L2"])],
    )
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    assert deduped[0].line == 87
    assert deduped[0].end_line == 89
    assert {c.item for c in deduped[0].asvs_controls} == {"V5.3.8", "V12.3.5"}


def test_sca_scoring_and_effort_grouped_by_unique_package():
    # 30 CVEs in a single outdated package should NOT produce 60h or -450 penalty
    findings = [
        EnrichedFinding(
            finding=Finding(
                id=f"cve-{i}",
                category=FindingCategory.SCA,
                tool="pip-audit",
                rule_id=f"CVE-2026-{i:04d}",
                title=f"pillow CVE {i}",
                message="vuln",
                severity=Severity.HIGH,
                file_path="requirements.txt",
                line=1,
                package_name="pillow",
                package_version="10.0.0",
                cve=f"CVE-2026-{i:04d}",
            )
        )
        for i in range(30)
    ]
    score = calculate_security_score(findings)
    assert score.score == 92  # 100 - 8 (single HIGH package penalty)
    assert score.estimated_remediation_hours <= 1.5


def test_npm_package_json_sbom_and_npm_audit_parser(tmp_path: Path):
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {
                "name": "demo-app",
                "dependencies": {"react": "^19.0.0", "axios": "1.6.0"},
                "devDependencies": {"vite": "~6.0.0"},
            }
        ),
        encoding="utf-8",
    )
    comps = _parse_package_json_components([pkg])
    purls = {c.purl for c in comps}
    assert "pkg:npm/react@19.0.0" in purls
    assert "pkg:npm/axios@1.6.0" in purls
    assert "pkg:npm/vite@6.0.0" in purls

    sample_audit = {
        "vulnerabilities": {
            "axios": {
                "name": "axios",
                "severity": "high",
                "range": "<1.7.4",
                "fixAvailable": {"name": "axios", "version": "1.7.4"},
                "via": [
                    {
                        "source": 1099123,
                        "title": "Axios SSRF vulnerability",
                        "severity": "high",
                        "cwe": ["CWE-918"],
                        "url": "https://github.com/advisories/GHSA-demo",
                    }
                ],
            }
        }
    }
    sca_findings = _parse_npm_audit_json(sample_audit, "package.json")
    assert len(sca_findings) == 1
    assert sca_findings[0].tool == "npm-audit"
    assert sca_findings[0].package_name == "axios"
    assert sca_findings[0].severity == Severity.HIGH
    assert "axios@1.7.4" in sca_findings[0].fixed_versions


def test_secrets_skips_generic_test_mocks_but_catches_real_provider_keys(tmp_path: Path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_auth.py").write_text(
        'openai_api_key = "sk-local-mock-value"\n'
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )

    # Default mode: skips generic mock, STILL catches real AWS key pattern!
    cfg_default = VulpyConfig(target_path=tmp_path, enable_llm=False)
    findings_default, _ = run_secrets_scan(cfg_default)
    assert len(findings_default) == 1
    assert findings_default[0].rule_id == "vulpy.secret.aws-access-key"

    # Explicit include_test_secrets=True catches both
    cfg_all = VulpyConfig(target_path=tmp_path, enable_llm=False, include_test_secrets=True)
    findings_all, _ = run_secrets_scan(cfg_all)
    assert len(findings_all) == 2
