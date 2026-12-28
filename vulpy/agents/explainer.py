"""Agent 2 — Explainer: translates SAST/SCA/Secret findings into actionable developer guidance."""

from __future__ import annotations

import json

from vulpy.llm import LLMClient
from vulpy.models import Explanation, Finding

DETERMINISTIC_KNOWLEDGE_ES: dict[str, tuple[str, str, str, str]] = {
    "CWE-78": (
        "Inyección de comandos del sistema operativo (OS Command Injection).",
        "Un atacante que controle parte del argumento puede encadenar comandos (; && | $()) y ejecutar código arbitrario en el servidor.",
        "Compromiso total del host/contenedor, robo de credenciales y movimiento lateral.",
        "Usa listas de argumentos con subprocess.run([...], shell=False) y valida cualquier entrada contra una allowlist.",
    ),
    "CWE-89": (
        "Inyección SQL (SQL Injection) por concatenación o interpolación de cadenas.",
        "Un atacante puede manipular la consulta SQL para leer, modificar o borrar toda la base de datos o evadir autenticación.",
        "Exfiltración masiva de datos sensibles, corrupción de la base de datos e incumplimiento regulatorio.",
        "Usa siempre consultas parametrizadas (placeholders ? o %s) o el ORM con bindings seguros.",
    ),
    "CWE-95": (
        "Ejecución arbitraria de código mediante eval() o exec().",
        "Cualquier entrada controlada por el usuario evaluada con eval/exec permite ejecutar código Python arbitrario.",
        "Ejecución remota de código (RCE) y control completo de la aplicación.",
        "Nunca uses eval/exec sobre datos externos; emplea ast.literal_eval() o parsers estructurados (json).",
    ),
    "CWE-502": (
        "Deserialización insegura (pickle / yaml.load sin SafeLoader).",
        "Al deserializar un payload malicioso se instancian objetos arbitrarios que ejecutan código del sistema.",
        "Ejecución remota de código (RCE) en el servidor.",
        "Usa JSON para intercambio de datos y yaml.safe_load() para YAML; evita pickle con datos no confiables.",
    ),
    "CWE-798": (
        "Credencial o secreto hardcodeado en el código fuente.",
        "Cualquiera con acceso al repositorio, logs o historial de Git puede extraer la clave y acceder a los servicios asociados.",
        "Acceso no autorizado a infraestructura, fuga de datos y cargos financieros inesperados.",
        "Rota la credencial de inmediato y cárgala mediante variables de entorno o un gestor de secretos.",
    ),
    "CWE-328": (
        "Uso de algoritmo de hash criptográfico débil (MD5/SHA-1).",
        "MD5 y SHA-1 son vulnerables a colisiones y ataques de fuerza bruta acelerados por GPU.",
        "Compromiso de integridad o recuperación rápida de contraseñas filtradas.",
        "Usa SHA-256/SHA-3 para integridad y Argon2id o bcrypt para contraseñas.",
    ),
    "CWE-295": (
        "Validación de certificados TLS deshabilitada (verify=False).",
        "Un atacante en la red puede interceptar y modificar el tráfico HTTPS mediante un ataque Man-in-the-Middle (MITM).",
        "Robo de tokens, credenciales y manipulación de respuestas de APIs externas.",
        "Mantén verify=True (por defecto) y configura el bundle de CA corporativo si corresponde.",
    ),
    "CWE-1035": (
        "Dependencia de terceros con vulnerabilidad conocida (CVE).",
        "Un atacante puede explotar vulnerabilidades públicas documentadas en la librería instalada.",
        "Según el CVE: desde denegación de servicio hasta ejecución remota de código o fuga de datos.",
        "Actualiza el paquete a una versión parcheada y automatiza alertas SCA en CI/CD.",
    ),
}

DETERMINISTIC_KNOWLEDGE_EN: dict[str, tuple[str, str, str, str]] = {
    "CWE-78": (
        "OS Command Injection via shell invocation.",
        "An attacker controlling any part of the input can chain shell commands (; && | $()) and execute arbitrary OS commands.",
        "Full host/container compromise, secret theft, and lateral movement.",
        "Pass argument lists to subprocess.run([...], shell=False) and validate inputs against an allowlist.",
    ),
    "CWE-89": (
        "SQL Injection via dynamic string interpolation/concatenation.",
        "An attacker can alter the SQL query to bypass authentication or dump/modify the entire database.",
        "Sensitive data breach, data tampering, and compliance failure.",
        "Always use parameterized queries (? or %s placeholders) or safe ORM bindings.",
    ),
    "CWE-95": (
        "Arbitrary code execution via eval() or exec().",
        "Untrusted input passed to eval/exec runs arbitrary Python code in the process context.",
        "Remote Code Execution (RCE) and full application takeover.",
        "Avoid eval/exec; use ast.literal_eval() or structured parsers like JSON.",
    ),
    "CWE-502": (
        "Insecure deserialization (pickle / unsafe yaml.load).",
        "Crafted payloads trigger arbitrary object instantiation and OS command execution during deserialization.",
        "Remote Code Execution (RCE) on the server.",
        "Use JSON or yaml.safe_load(); never unpickle untrusted data.",
    ),
    "CWE-798": (
        "Hardcoded credential or API secret in source code.",
        "Anyone with read access to the repository or Git history can extract and abuse the credential.",
        "Unauthorized access to cloud/API resources, data exposure, and financial loss.",
        "Rotate the exposed secret immediately and load secrets via environment variables or a secret manager.",
    ),
    "CWE-328": (
        "Weak cryptographic hash algorithm (MD5/SHA-1).",
        "MD5 and SHA-1 suffer from practical collisions and fast brute-force cracking.",
        "Integrity bypass or rapid password recovery upon leak.",
        "Use SHA-256/SHA-3 for integrity and Argon2id/bcrypt for password hashing.",
    ),
    "CWE-295": (
        "TLS certificate verification disabled (verify=False).",
        "A network attacker can intercept or tamper with HTTPS traffic via Man-in-the-Middle (MITM).",
        "Credential theft and tampered API responses.",
        "Keep TLS verification enabled (verify=True) and configure custom CA bundles properly.",
    ),
    "CWE-1035": (
        "Third-party dependency with a known CVE.",
        "Attackers routinely scan for and exploit public CVEs in outdated packages.",
        "Ranges from DoS to RCE or data exfiltration depending on the CVE.",
        "Upgrade the dependency to a patched version and enforce SCA checks in CI/CD.",
    ),
}


def _deterministic_explanation(finding: Finding, language: str = "es") -> Explanation:
    table = DETERMINISTIC_KNOWLEDGE_ES if language == "es" else DETERMINISTIC_KNOWLEDGE_EN
    for cwe in finding.cwe:
        if cwe in table:
            summary, exploit, impact, rule = table[cwe]
            return Explanation(
                summary=summary,
                exploit_scenario=exploit,
                impact=impact,
                prevention_rule=rule,
                source="deterministic",
            )
    if language == "es":
        return Explanation(
            summary=finding.message,
            exploit_scenario="Un atacante puede abusar de este patrón inseguro para comprometer la confidencialidad, integridad o disponibilidad de la app.",
            impact=f"Riesgo de severidad {finding.severity.value} en {finding.file_path}:{finding.line}.",
            prevention_rule="Aplica validación estricta de entradas, principio de mínimo privilegio y los controles OWASP ASVS correspondientes.",
            source="deterministic",
        )
    return Explanation(
        summary=finding.message,
        exploit_scenario="An attacker can abuse this insecure pattern to compromise confidentiality, integrity, or availability.",
        impact=f"{finding.severity.value} severity risk at {finding.file_path}:{finding.line}.",
        prevention_rule="Apply strict input validation, least privilege, and the mapped OWASP ASVS controls.",
        source="deterministic",
    )


def explain_finding(
    finding: Finding,
    llm: LLMClient,
    language: str = "es",
) -> Explanation:
    """Generate a structured explanation using LLM with deterministic fallback."""
    if not llm.enabled:
        return _deterministic_explanation(finding, language=language)

    lang_name = "Spanish" if language == "es" else "English"
    system_prompt = (
        f"You are an AppSec engineer explaining a security finding clearly in {lang_name}. "
        "Return ONLY valid JSON with keys: "
        '{"summary": "...", "exploit_scenario": "...", "impact": "...", "prevention_rule": "..."}. '
        "Keep each value concise (1-2 sentences)."
    )
    payload = {
        "title": finding.title,
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "cwe": finding.cwe,
        "owasp": finding.owasp,
        "file": f"{finding.file_path}:{finding.line}",
        "message": finding.message,
        "snippet": finding.code_snippet[:600],
    }
    parsed = llm.complete_json("explain", system_prompt, json.dumps(payload, ensure_ascii=False))
    if isinstance(parsed, dict) and parsed.get("summary"):
        return Explanation(
            summary=str(parsed.get("summary", finding.message)),
            exploit_scenario=str(parsed.get("exploit_scenario", "")),
            impact=str(parsed.get("impact", "")),
            prevention_rule=str(parsed.get("prevention_rule", "")),
            source="llm",
        )
    return _deterministic_explanation(finding, language=language)
