"""End-to-end integration tests for pipeline, reporters, and CLI."""

import json
from pathlib import Path

from click.testing import CliRunner

from vulpy.cli import cli
from vulpy.config import VulpyConfig
from vulpy.pipeline import run_pipeline
from vulpy.reporters.html import render_html
from vulpy.reporters.json_reporter import render_json
from vulpy.reporters.markdown import render_markdown
from vulpy.reporters.sarif import render_sarif


def test_pipeline_and_all_reporters_on_vulnerable_sample(tmp_path: Path):
    target_dir = tmp_path / "sample"
    target_dir.mkdir()
    (target_dir / "bad.py").write_text(
        "import subprocess\ndef run(x):\n    subprocess.run(x, shell=True)\n",
        encoding="utf-8",
    )

    cfg = VulpyConfig(
        target_path=target_dir,
        enable_llm=False,
        provider="none",
        enable_sca=False,
        enable_sbom=False,
    )
    report = run_pipeline(cfg)
    assert report.gate.status == "FAIL"
    assert report.summary.total_findings >= 1
    assert report.summary.verified_patches >= 1

    md = render_markdown(report)
    assert "Vulpy AI Security Report" in md
    assert "FAIL" in md

    html = render_html(report)
    assert "<!DOCTYPE html>" in html
    assert "GATE: FAIL" in html

    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    parsed_json = json.loads(render_json(report))
    assert parsed_json["gate"]["status"] == "FAIL"


def test_cli_exit_codes_and_report_files(tmp_path: Path):
    runner = CliRunner()

    # Clean file -> exit 0
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    out_clean = tmp_path / "out_clean"
    res_clean = runner.invoke(
        cli,
        ["scan", str(clean_dir), "--no-llm", "--no-sca", "--format", "md,json,sarif,html", "--output-dir", str(out_clean), "--quiet"],
    )
    assert res_clean.exit_code == 0
    assert (out_clean / "vulpy-report.md").exists()
    assert (out_clean / "vulpy-report.html").exists()
    assert (out_clean / "vulpy-report.json").exists()
    assert (out_clean / "vulpy-report.sarif").exists()

    # Vulnerable file -> exit 1
    vuln_dir = tmp_path / "vuln"
    vuln_dir.mkdir()
    (vuln_dir / "malo.py").write_text("import os\nos.system('id')\n", encoding="utf-8")
    res_vuln = runner.invoke(
        cli,
        ["scan", str(vuln_dir), "--no-llm", "--no-sca", "--quiet", "--output-dir", str(tmp_path / "out_vuln")],
    )
    assert res_vuln.exit_code == 1
