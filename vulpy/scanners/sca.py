"""SCA (Software Composition Analysis) via pip-audit and SBOM generation via CycloneDX."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from vulpy.asvs import lookup_asvs_for_cwes
from vulpy.config import VulpyConfig
from vulpy.models import Finding, FindingCategory, SBOMComponent, Severity


def _find_requirements_files(target: Path, exclude_dirs: tuple[str, ...]) -> list[Path]:
    if target.is_file():
        return [target] if target.name.startswith("requirements") and target.suffix == ".txt" else []
    excluded = set(exclude_dirs)
    files: list[Path] = []
    for path in target.rglob("requirements*.txt"):
        if any(part in excluded for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def _parse_requirements_components(req_files: list[Path]) -> list[SBOMComponent]:
    components: list[SBOMComponent] = []
    seen: set[tuple[str, str]] = set()
    req_pattern = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:[=<>!~]+\s*([A-Za-z0-9_.\-+*]+))?")
    for req_file in req_files:
        try:
            lines = req_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines:
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            match = req_pattern.match(stripped)
            if not match:
                continue
            name = match.group(1)
            version = match.group(2) or "unpinned"
            key = (name.lower(), version)
            if key not in seen:
                seen.add(key)
                purl = f"pkg:pypi/{name.lower()}@{version}" if version != "unpinned" else f"pkg:pypi/{name.lower()}"
                components.append(SBOMComponent(name=name, version=version, purl=purl))
    return components


def generate_sbom(
    target: Path,
    exclude_dirs: tuple[str, ...] = (),
    output_path: Path | None = None,
) -> tuple[list[SBOMComponent], list[str]]:
    """Generate CycloneDX SBOM from requirements files or fallback parser."""
    warnings: list[str] = []
    req_files = _find_requirements_files(target, exclude_dirs)
    cyclonedx_bin = shutil.which("cyclonedx-py")

    if cyclonedx_bin and req_files:
        tmp_out = output_path or Path(tempfile.gettempdir()) / "vulpy-sbom.json"
        try:
            proc = subprocess.run(
                [cyclonedx_bin, "requirements", str(req_files[0]), "-o", str(tmp_out)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode == 0 and tmp_out.exists():
                raw = json.loads(tmp_out.read_text(encoding="utf-8"))
                comps = [
                    SBOMComponent(
                        name=c.get("name", "unknown"),
                        version=c.get("version", "unknown"),
                        purl=c.get("purl", ""),
                    )
                    for c in raw.get("components", [])
                ]
                if comps:
                    return comps, warnings
        except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
            warnings.append(f"cyclonedx-py failed ({exc}); using built-in requirements SBOM parser.")

    comps = _parse_requirements_components(req_files)
    if output_path and comps:
        sbom_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": c.name, "version": c.version, "purl": c.purl}
                for c in comps
            ],
        }
        try:
            output_path.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
        except OSError:
            pass
    return comps, warnings


def _run_pip_audit_on_file(req_file: Path, base_target: Path) -> tuple[list[Finding], list[str]]:
    warnings: list[str] = []
    pip_audit_bin = shutil.which("pip-audit")
    if not pip_audit_bin:
        warnings.append("pip-audit binary not found on PATH; skipping Python SCA vulnerability check.")
        return [], warnings

    try:
        proc = subprocess.run(
            [pip_audit_bin, "-r", str(req_file), "-f", "json", "--progress-spinner", "off"],
            capture_output=True,
            text=True,
            timeout=90,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        warnings.append(f"pip-audit failed on {req_file.name}: {exc}")
        return [], warnings

    if not proc.stdout.strip():
        if proc.returncode not in (0, 1):
            err = (proc.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
            warnings.append(f"pip-audit skipped {req_file.name}: {err[0]}")
        return [], warnings

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        warnings.append(f"pip-audit produced non-JSON output for {req_file.name}.")
        return [], warnings

    deps = payload.get("dependencies", []) if isinstance(payload, dict) else payload
    try:
        rel_req = str(req_file.resolve().relative_to(base_target.resolve()))
    except Exception:
        rel_req = str(req_file)

    findings: list[Finding] = []
    for dep in deps:
        pkg = dep.get("name", "unknown")
        version = dep.get("version", "unknown")
        for vuln in dep.get("vulns", []):
            vuln_id = vuln.get("id", "UNKNOWN-CVE")
            aliases = vuln.get("aliases", []) or []
            cve = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)
            fix_versions = vuln.get("fix_versions", []) or []
            description = vuln.get("description") or f"Known vulnerability {cve} in {pkg}=={version}."
            fid = hashlib.sha256(f"pip-audit|{pkg}|{version}|{vuln_id}".encode()).hexdigest()[:12]
            cwes = ["CWE-1035"]
            findings.append(
                Finding(
                    id=fid,
                    category=FindingCategory.SCA,
                    tool="pip-audit",
                    rule_id=vuln_id,
                    title=f"Vulnerable dependency: {pkg}=={version} ({cve})",
                    message=description.strip()[:600],
                    severity=Severity.HIGH,
                    file_path=rel_req,
                    line=1,
                    code_snippet=f"{pkg}=={version}",
                    cwe=cwes,
                    owasp=["A06:2021-Vulnerable and Outdated Components"],
                    asvs_controls=lookup_asvs_for_cwes(cwes),
                    package_name=pkg,
                    package_version=version,
                    fixed_versions=fix_versions,
                    cve=cve,
                )
            )
    return findings, warnings


def run_sca(config: VulpyConfig) -> tuple[list[Finding], list[SBOMComponent], list[str]]:
    warnings: list[str] = []
    sbom_components: list[SBOMComponent] = []
    findings: list[Finding] = []

    if config.enable_sbom:
        sbom_components, sbom_warn = generate_sbom(
            config.target_path, exclude_dirs=config.exclude_dirs
        )
        warnings.extend(sbom_warn)

    if not config.enable_sca:
        return findings, sbom_components, warnings

    req_files = _find_requirements_files(config.target_path, config.exclude_dirs)
    for req_file in req_files:
        f_list, w_list = _run_pip_audit_on_file(req_file, config.target_path)
        findings.extend(f_list)
        warnings.extend(w_list)

    return findings, sbom_components, warnings
