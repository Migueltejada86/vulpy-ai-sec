"""SAST scanner using Semgrep (registry + bundled rules) with Python AST fallback."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from vulpy.asvs import lookup_asvs_for_cwes, lookup_owasp_for_cwes, normalize_cwe
from vulpy.config import VulpyConfig
from vulpy.models import Finding, FindingCategory, Severity

BUNDLED_RULES = Path(__file__).resolve().parent.parent / "data" / "rules.yaml"


def _finding_id(tool: str, rule_id: str, file_path: str, line: int) -> str:
    raw = f"{tool}|{rule_id}|{file_path}|{line}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def _extract_snippet(file_path: Path, line: int, context: int = 2) -> str:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    start = max(0, line - 1 - context)
    end = min(len(lines), line + context)
    return "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(start, end))


def _normalize_path(path_str: str, base_path: Path) -> str:
    try:
        resolved = Path(path_str).resolve()
        base_resolved = base_path.resolve()
        if base_resolved.is_file():
            base_resolved = base_resolved.parent
        return str(resolved.relative_to(base_resolved))
    except Exception:
        return path_str


def _parse_semgrep_results(data: dict, base_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule_id = item.get("check_id", "semgrep.unknown")
        file_str = item.get("path", "")
        line = int(item.get("start", {}).get("line", 1))
        end_line = int(item.get("end", {}).get("line", line))
        rel_path = _normalize_path(file_str, base_path)

        raw_cwes = meta.get("cwe", [])
        if isinstance(raw_cwes, str):
            raw_cwes = [raw_cwes]
        cwes = [normalize_cwe(c) for c in raw_cwes]

        raw_owasp = meta.get("owasp", [])
        if isinstance(raw_owasp, str):
            raw_owasp = [raw_owasp]
        owasp = list(raw_owasp) or lookup_owasp_for_cwes(cwes)

        severity = Severity.from_raw(meta.get("impact") or extra.get("severity"))
        if extra.get("severity", "").upper() == "ERROR" and severity.rank < Severity.HIGH.rank:
            severity = Severity.HIGH

        snippet = extra.get("lines") or ""
        if not snippet or snippet.strip() == "requires login":
            snippet = _extract_snippet(Path(file_str), line)

        findings.append(
            Finding(
                id=_finding_id("semgrep", rule_id, rel_path, line),
                category=FindingCategory.SAST,
                tool="semgrep",
                rule_id=rule_id,
                title=rule_id.split(".")[-1].replace("-", " ").replace("_", " ").title(),
                message=extra.get("message", "Security finding detected by Semgrep."),
                severity=severity,
                file_path=rel_path,
                line=line,
                end_line=end_line,
                code_snippet=snippet,
                cwe=cwes,
                owasp=owasp,
                asvs_controls=lookup_asvs_for_cwes(cwes),
            )
        )
    return findings


def run_semgrep_scan(
    target: Path,
    exclude_dirs: tuple[str, ...] = (),
    use_registry: bool = True,
) -> tuple[list[Finding], list[str]]:
    """Run Semgrep using bundled rules (and optionally p/security-audit)."""
    warnings: list[str] = []
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        warnings.append("semgrep binary not found on PATH; using built-in Python AST SAST fallback.")
        return run_python_ast_scan(target, exclude_dirs=exclude_dirs), warnings

    configs: list[str] = []
    if BUNDLED_RULES.exists():
        configs.extend(["--config", str(BUNDLED_RULES)])
    if use_registry:
        configs.extend(["--config", "p/security-audit"])

    exclude_args: list[str] = []
    for d in exclude_dirs:
        exclude_args.extend(["--exclude", d])

    def _invoke(cfg_args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [semgrep_bin, "--json", "--quiet", "--metrics=off", *cfg_args, *exclude_args, str(target)],
            capture_output=True,
            text=True,
            timeout=120,
        )

    try:
        proc = _invoke(configs)
        if proc.returncode not in (0, 1) and use_registry and BUNDLED_RULES.exists():
            warnings.append(
                "Semgrep registry config failed (possibly offline); retrying with bundled local rules."
            )
            proc = _invoke(["--config", str(BUNDLED_RULES)])
    except (subprocess.TimeoutExpired, OSError) as exc:
        warnings.append(f"Semgrep execution failed ({exc}); falling back to Python AST SAST.")
        return run_python_ast_scan(target, exclude_dirs=exclude_dirs), warnings

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        warnings.append(
            f"Semgrep returned exit code {proc.returncode}; falling back to Python AST SAST."
        )
        return run_python_ast_scan(target, exclude_dirs=exclude_dirs), warnings

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        warnings.append("Semgrep returned invalid JSON; falling back to Python AST SAST.")
        return run_python_ast_scan(target, exclude_dirs=exclude_dirs), warnings

    findings = _parse_semgrep_results(payload, target)
    return findings, warnings


def _iter_python_files(target: Path, exclude_dirs: tuple[str, ...]) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    excluded = set(exclude_dirs)
    files: list[Path] = []
    for path in target.rglob("*.py"):
        if any(part in excluded for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_true_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "format"
    ):
        return True
    return False


def run_python_ast_scan(
    target: Path,
    exclude_dirs: tuple[str, ...] = (),
) -> list[Finding]:
    """Deterministic built-in Python AST SAST scanner (zero external dependencies)."""
    findings: list[Finding] = []
    for py_file in _iter_python_files(target, exclude_dirs):
        try:
            source = py_file.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, SyntaxError):
            continue

        rel_path = _normalize_path(str(py_file), target)

        def _add(rule_id: str, title: str, msg: str, severity: Severity, node: ast.AST, cwe: str) -> None:
            line = getattr(node, "lineno", 1)
            end_line = getattr(node, "end_lineno", line)
            cwes = [cwe]
            findings.append(
                Finding(
                    id=_finding_id("vulpy-ast", rule_id, rel_path, line),
                    category=FindingCategory.SAST,
                    tool="vulpy-ast",
                    rule_id=rule_id,
                    title=title,
                    message=msg,
                    severity=severity,
                    file_path=rel_path,
                    line=line,
                    end_line=end_line,
                    code_snippet=_extract_snippet(py_file, line),
                    cwe=cwes,
                    owasp=lookup_owasp_for_cwes(cwes),
                    asvs_controls=lookup_asvs_for_cwes(cwes),
                )
            )

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node.func)
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

            if name in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
            } and _is_true_const(kw_map.get("shell")):
                _add(
                    "vulpy.python.command-injection-subprocess-shell",
                    "Command Injection via subprocess(shell=True)",
                    "Subprocess call with shell=True enables OS command injection if input is untrusted.",
                    Severity.HIGH,
                    node,
                    "CWE-78",
                )
            elif name in {"os.system", "os.popen"}:
                _add(
                    "vulpy.python.command-injection-os-system",
                    "Command Injection via os.system/os.popen",
                    f"{name}() executes commands through the OS shell and risks command injection.",
                    Severity.HIGH,
                    node,
                    "CWE-78",
                )
            elif name in {"eval", "exec"}:
                _add(
                    "vulpy.python.code-injection-eval-exec",
                    f"Arbitrary Code Execution via {name}()",
                    f"Use of {name}() can execute arbitrary Python code when fed untrusted data.",
                    Severity.CRITICAL,
                    node,
                    "CWE-95",
                )
            elif name in {"pickle.loads", "pickle.load"}:
                _add(
                    "vulpy.python.insecure-deserialization-pickle",
                    "Insecure Deserialization (pickle)",
                    "Deserializing untrusted payloads with pickle leads to remote code execution.",
                    Severity.HIGH,
                    node,
                    "CWE-502",
                )
            elif name == "yaml.load" and "Loader" not in kw_map:
                _add(
                    "vulpy.python.insecure-yaml-load",
                    "Insecure YAML Deserialization",
                    "yaml.load() without SafeLoader allows arbitrary object instantiation.",
                    Severity.HIGH,
                    node,
                    "CWE-502",
                )
            elif name.endswith(".execute") and node.args and _is_dynamic_sql_arg(node.args[0]):
                _add(
                    "vulpy.python.sql-injection-format",
                    "Potential SQL Injection",
                    "Dynamic SQL query built via string interpolation/concatenation. Use parameterized queries.",
                    Severity.CRITICAL,
                    node,
                    "CWE-89",
                )
            elif name in {"hashlib.md5", "hashlib.sha1"}:
                _add(
                    "vulpy.python.weak-hash-md5-sha1",
                    "Weak Cryptographic Hash",
                    f"{name}() is cryptographically broken. Prefer SHA-256 or Argon2/bcrypt for passwords.",
                    Severity.MEDIUM,
                    node,
                    "CWE-328",
                )
            elif name.startswith("requests.") and _is_false_const(kw_map.get("verify")):
                _add(
                    "vulpy.python.tls-verify-disabled",
                    "TLS Certificate Verification Disabled",
                    "Setting verify=False disables TLS certificate checks and enables MITM attacks.",
                    Severity.MEDIUM,
                    node,
                    "CWE-295",
                )
            elif name.endswith(".run") and _is_true_const(kw_map.get("debug")):
                _add(
                    "vulpy.python.flask-debug-enabled",
                    "Debug Mode Enabled",
                    "Running a web server with debug=True exposes interactive debugging tools.",
                    Severity.MEDIUM,
                    node,
                    "CWE-489",
                )

    return findings


def run_sast(config: VulpyConfig) -> tuple[list[Finding], list[str]]:
    if not config.enable_sast:
        return [], []
    return run_semgrep_scan(config.target_path, exclude_dirs=config.exclude_dirs, use_registry=True)
