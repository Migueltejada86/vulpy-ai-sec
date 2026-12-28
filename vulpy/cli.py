"""Vulpy CLI built with Click."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from vulpy import __version__
from vulpy.config import VulpyConfig
from vulpy.models import Severity
from vulpy.pipeline import run_pipeline
from vulpy.reporters.html import render_html
from vulpy.reporters.json_reporter import render_json
from vulpy.reporters.markdown import render_markdown
from vulpy.reporters.sarif import render_sarif


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="vulpy")
def cli() -> None:
    """Vulpy — AI-Enabled AppSec Pipeline (SAST + SCA + Secrets + SBOM + Auto-Patch)."""


@cli.command("scan")
@click.argument("target", default=".", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--fail-on",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], case_sensitive=False),
    default="HIGH",
    show_default=True,
    help="Minimum severity that causes the CI/CD Security Gate to fail (exit code 1).",
)
@click.option(
    "--provider",
    type=click.Choice(["auto", "groq", "openai", "gemini", "ollama", "none"], case_sensitive=False),
    default=None,
    help="LLM provider (defaults to VULPY_PROVIDER env or auto-detection).",
)
@click.option("--model", default="", help="Override default LLM model name.")
@click.option(
    "--lang",
    type=click.Choice(["es", "en"], case_sensitive=False),
    default=None,
    help="Explanation language.",
)
@click.option("--no-llm", is_flag=True, help="Run deterministic offline mode (skip LLM calls).")
@click.option("--no-sca", is_flag=True, help="Skip SCA (pip-audit) dependency scanning.")
@click.option("--no-sbom", is_flag=True, help="Skip CycloneDX SBOM generation.")
@click.option("--no-secrets", is_flag=True, help="Skip secrets scanning.")
@click.option("--no-cache", is_flag=True, help="Disable LLM response disk cache.")
@click.option("--no-fail", is_flag=True, help="Always exit with code 0 even when gate fails.")
@click.option(
    "--format",
    "formats",
    default="md",
    show_default=True,
    help="Comma-separated output formats: md,html,json,sarif",
)
@click.option(
    "--output-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Directory where report artifacts (vulpy-report.*) will be written.",
)
@click.option("--quiet", is_flag=True, help="Suppress Markdown printout to stdout.")
def scan_cmd(
    target: Path,
    fail_on: str,
    provider: str | None,
    model: str,
    lang: str | None,
    no_llm: bool,
    no_sca: bool,
    no_sbom: bool,
    no_secrets: bool,
    no_cache: bool,
    no_fail: bool,
    formats: str,
    output_dir: Path,
    quiet: bool,
) -> None:
    """Scan a repository, directory, or file for security vulnerabilities."""
    config = VulpyConfig.from_env(
        target_path=target,
        fail_on=Severity[fail_on.upper()],
        provider=("none" if no_llm else provider.lower()) if (no_llm or provider) else None,
        model=model,
        language=lang.lower() if lang else None,
        enable_llm=not no_llm,
        enable_sca=not no_sca,
        enable_sbom=not no_sbom,
        enable_secrets=not no_secrets,
        use_cache=not no_cache,
    )

    report = run_pipeline(config)
    output_dir.mkdir(parents=True, exist_ok=True)

    requested_formats = {fmt.strip().lower() for fmt in formats.split(",") if fmt.strip()}
    md_text = render_markdown(report)

    written: list[Path] = []
    if "md" in requested_formats:
        p = output_dir / "vulpy-report.md"
        p.write_text(md_text, encoding="utf-8")
        written.append(p)
    if "html" in requested_formats:
        p = output_dir / "vulpy-report.html"
        p.write_text(render_html(report), encoding="utf-8")
        written.append(p)
    if "json" in requested_formats:
        p = output_dir / "vulpy-report.json"
        p.write_text(render_json(report), encoding="utf-8")
        written.append(p)
    if "sarif" in requested_formats:
        p = output_dir / "vulpy-report.sarif"
        p.write_text(render_sarif(report), encoding="utf-8")
        written.append(p)

    if not quiet:
        click.echo(md_text)

    if written:
        click.echo(
            f"\n[vulpy] Reports saved: {', '.join(str(p) for p in written)}",
            err=True,
        )

    if report.gate.status == "FAIL" and not no_fail:
        sys.exit(1)
    sys.exit(0)
