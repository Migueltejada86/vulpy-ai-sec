"""SCA (Python pip-audit + Node.js npm audit) and multi-ecosystem SBOM generation."""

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


def _find_files(target: Path, pattern: str, exclude_dirs: tuple[str, ...]) -> list[Path]:
    if target.is_file():
        return [target] if target.match(pattern) else []
    excluded = set(exclude_dirs)
    files: list[Path] = []
    for path in target.rglob(pattern):
        if any(part in excluded for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def _find_requirements_files(target: Path, exclude_dirs: tuple[str, ...]) -> list[Path]:
    if target.is_file():
        return [target] if target.name.startswith("requirements") and target.suffix == ".txt" else []
    return _find_files(target, "requirements*.txt", exclude_dirs)


def _find_package_json_files(target: Path, exclude_dirs: tuple[str, ...]) -> list[Path]:
    if target.is_file():
        return [target] if target.name == "package.json" else []
    return _find_files(target, "package.json", exclude_dirs)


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


def _parse_package_json_components(pkg_files: list[Path]) -> list[SBOMComponent]:
    components: list[SBOMComponent] = []
    seen: set[tuple[str, str]] = set()
    for pkg_file in pkg_files:
        try:
            data = json.loads(pkg_file.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, raw_ver in deps.items():
                ver = str(raw_ver).lstrip("^~>=< ").strip() or "unpinned"
                key = (name.lower(), ver)
                if key not in seen:
                    seen.add(key)
                    purl = f"pkg:npm/{name}@{ver}" if ver != "unpinned" else f"pkg:npm/{name}"
                    components.append(SBOMComponent(name=name, version=ver, purl=purl))
    return components


def generate_sbom(
    target: Path,
    exclude_dirs: tuple[str, ...] = (),
    output_path: Path | None = None,
) -> tuple[list[SBOMComponent], list[str]]:
    """Generate multi-ecosystem SBOM (Python CycloneDX/requirements + Node package.json)."""
    warnings: list[str] = []
    req_files = _find_requirements_files(target, exclude_dirs)
    pkg_files = _find_package_json_files(target, exclude_dirs)
    cyclonedx_bin = shutil.which("cyclonedx-py")

    py_comps: list[SBOMComponent] = []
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
                py_comps = [
                    SBOMComponent(
                        name=c.get("name", "unknown"),
                        version=c.get("version", "unknown"),
                        purl=c.get("purl", ""),
                    )
                    for c in raw.get("components", [])
                ]
        except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
            warnings.append(f"cyclonedx-py failed ({exc}); using built-in requirements SBOM parser.")

    if not py_comps and req_files:
        py_comps = _parse_requirements_components(req_files)

    npm_comps = _parse_package_json_components(pkg_files)

    # Merge Python + Node components deduplicated by PURL
    seen_purls: set[str] = set()
    all_comps: list[SBOMComponent] = []
    for comp in [*py_comps, *npm_comps]:
        key = comp.purl or f"{comp.name}@{comp.version}"
        if key not in seen_purls:
            seen_purls.add(key)
            all_comps.append(comp)

    if output_path and all_comps:
        sbom_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": c.name, "version": c.version, "purl": c.purl}
                for c in all_comps
            ],
        }
        try:
            output_path.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
        except OSError:
            pass
    return all_comps, warnings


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
                    title=f"Vulnerable Python dependency: {pkg}=={version} ({cve})",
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


def _parse_npm_audit_json(payload: dict, rel_manifest: str) -> list[Finding]:
    """Parse npm audit v7+ JSON output into typed Vulpy SCA findings."""
    findings: list[Finding] = []
    vulns = payload.get("vulnerabilities", {})
    if not isinstance(vulns, dict):
        return findings

    for pkg_name, info in vulns.items():
        if not isinstance(info, dict):
            continue
        severity = Severity.from_raw(info.get("severity"))
        pkg_range = str(info.get("range", "unknown"))
        fix_available = info.get("fixAvailable")
        fix_versions: list[str] = []
        if isinstance(fix_available, dict) and fix_available.get("version"):
            fix_versions = [f"{fix_available.get('name', pkg_name)}@{fix_available['version']}"]
        elif fix_available is True:
            fix_versions = ["npm audit fix"]

        via_list = info.get("via", []) or []
        advisories = [v for v in via_list if isinstance(v, dict)]
        if not advisories:
            # Transitive wrapper entry pointing only to another package name; skip duplicate noise
            continue

        for adv in advisories:
            adv_id = str(adv.get("source") or adv.get("url") or f"npm-{pkg_name}")
            title_txt = str(adv.get("title") or f"Vulnerability in {pkg_name}")
            adv_sev = Severity.from_raw(adv.get("severity") or severity.value)
            raw_cwes = adv.get("cwe", []) or ["CWE-1035"]
            cwes = [str(c) for c in raw_cwes] if isinstance(raw_cwes, list) else [str(raw_cwes)]
            url = adv.get("url", "")
            msg = f"{title_txt} ({pkg_name} {pkg_range})." + (f" Advisory: {url}" if url else "")
            fid = hashlib.sha256(f"npm-audit|{pkg_name}|{adv_id}".encode()).hexdigest()[:12]
            findings.append(
                Finding(
                    id=fid,
                    category=FindingCategory.SCA,
                    tool="npm-audit",
                    rule_id=f"GHSA-{adv_id}" if adv_id.isdigit() else adv_id,
                    title=f"Vulnerable npm dependency: {pkg_name} ({title_txt[:60]})",
                    message=msg[:600],
                    severity=adv_sev,
                    file_path=rel_manifest,
                    line=1,
                    code_snippet=f"{pkg_name}: {pkg_range}",
                    cwe=cwes,
                    owasp=["A06:2021-Vulnerable and Outdated Components"],
                    asvs_controls=lookup_asvs_for_cwes(cwes),
                    package_name=pkg_name,
                    package_version=pkg_range,
                    fixed_versions=fix_versions,
                    cve=adv_id if adv_id.startswith(("CVE-", "GHSA-")) else f"npm-{adv_id}",
                )
            )
    return findings


def _run_npm_audit_on_dir(pkg_json: Path, base_target: Path) -> tuple[list[Finding], list[str]]:
    warnings: list[str] = []
    pkg_dir = pkg_json.parent
    lockfile = pkg_dir / "package-lock.json"
    if not lockfile.exists():
        return [], warnings

    npm_bin = shutil.which("npm")
    if not npm_bin:
        warnings.append("npm binary not found on PATH; skipping Node.js SCA vulnerability check.")
        return [], warnings

    try:
        proc = subprocess.run(
            [npm_bin, "audit", "--json", "--package-lock-only"],
            cwd=pkg_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        warnings.append(f"npm audit failed in {pkg_dir.name}: {exc}")
        return [], warnings

    if not proc.stdout.strip():
        return [], warnings

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        warnings.append(f"npm audit produced non-JSON output in {pkg_dir.name}.")
        return [], warnings

    if "error" in payload and not payload.get("vulnerabilities"):
        err_summary = payload["error"].get("summary", "network or registry error")
        warnings.append(f"npm audit skipped in {pkg_dir.name}: {err_summary}")
        return [], warnings

    try:
        rel_manifest = str(pkg_json.resolve().relative_to(base_target.resolve()))
    except Exception:
        rel_manifest = str(pkg_json)

    return _parse_npm_audit_json(payload, rel_manifest), warnings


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

    for req_file in _find_requirements_files(config.target_path, config.exclude_dirs):
        f_list, w_list = _run_pip_audit_on_file(req_file, config.target_path)
        findings.extend(f_list)
        warnings.extend(w_list)

    for pkg_json in _find_package_json_files(config.target_path, config.exclude_dirs):
        f_list, w_list = _run_npm_audit_on_dir(pkg_json, config.target_path)
        findings.extend(f_list)
        warnings.extend(w_list)

    return findings, sbom_components, warnings
