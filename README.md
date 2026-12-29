# 🛡️ Vulpy v2.2 — AI-Enabled AppSec Pipeline

Pipeline modular de seguridad en Python puro que automatiza **SAST + SCA (Python & Node.js) + Secrets + SBOM + OWASP ASVS 4.0 + Auto-Patching verificado + CI/CD Security Gate**.

Diseñado para equipos de desarrollo, startups y auditorías AppSec que necesitan detectar vulnerabilidades reales, generar reportes ejecutivos listos para auditoría y proponer parches verificados en sandbox sin depender de frameworks pesados.

---

## ✨ Qué incluye v2.2

- **SAST real (`vulpy/scanners/sast.py`)**: ejecuta **Semgrep** (`p/security-audit` + reglas locales empaquetadas en `vulpy/data/rules.yaml`) con fallback determinista por AST de Python para entornos offline.
- **SCA + SBOM multi-ecosistema (`vulpy/scanners/sca.py`)**: auditoría real de dependencias Python (`pip-audit` + CycloneDX) **y Node.js/TS (`npm audit` + `package.json` SBOM `pkg:npm/...`)**, sin datos hardcodeados.
- **Secrets Scanner inteligente (`vulpy/scanners/secrets.py`)**: detección de credenciales hardcodeadas (AWS, GitHub, Groq, OpenAI, claves privadas y secretos genéricos) con **redacción automática** (incluso en líneas de contexto de diffs) y filtrado inteligente de mocks en `tests/` (`--include-test-secrets` opcional; claves reales de proveedor siempre alertan).
- **Mapeo determinista OWASP Top 10 (2021) + OWASP ASVS 4.0 (`vulpy/asvs.py`)**: enlaza cada CWE contra `vulpy/data/owasp-asvs-4.0.csv` sin alucinaciones.
- **Pipeline Multi-Agente modular (`vulpy/agents/`)**:
  1. **Triage (`triage.py`)**: deduplicación multilínea (±3 líneas por archivo/CWE) y filtrado opcional de falsos positivos con LLM.
  2. **Explainer (`explainer.py`)**: explicación en español o inglés (escenario de explotación, impacto y regla de prevención).
  3. **Patcher (`patcher.py`)**: genera `diff` unificado redactado y código corregido (LLM o remediación determinista).
  4. **Tester (`tester.py`)**: genera tests `pytest` específicos para cada vulnerabilidad detectada.
  5. **Verifier (`verifier.py`)**: aplica el parche en un sandbox temporal, valida sintaxis con `ast.parse` y re-escanea para marcar el fix como **VERIFIED**.
  6. **Red Team / Security Gate (`redteam.py`)**: Score 0–100 (A–F) y esfuerzo de remediación **agrupado por paquete único en SCA** + gate determinista `PASS`/`FAIL`.
- **Multi-provider LLM + Caché en disco (`vulpy/llm.py`, `vulpy/cache.py`)**: soporta **Groq**, **OpenAI**, **Gemini**, **Ollama** (local) y modo **`--no-llm`** 100% determinista/offline. Cachea por hash SHA-256 para ahorrar tokens en CI.
- **4 formatos de reporte (`vulpy/reporters/`)**:
  - **Markdown** (`vulpy-report.md`) — ideal para comentarios automáticos en Pull Requests.
  - **HTML Ejecutivo / Print-to-PDF** (`vulpy-report.html`) — listo para entregar en auditorías de clientes.
  - **SARIF 2.1.0** (`vulpy-report.sarif`) — integración nativa con GitHub Code Scanning (*Security tab*).
  - **JSON** (`vulpy-report.json`) — consumo por dashboards y automatizaciones.

---

## 📦 Instalación

```bash
git clone https://github.com/Migueltejada86/vulpy-ai-sec.git
cd vulpy-ai-sec
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[scanners,dev]"
```

Configura opcionalmente un proveedor LLM copiando `.env.example` a `.env`:

```bash
cp .env.example .env
# Configura GROQ_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY u OLLAMA_BASE_URL
```

> Si no hay ninguna API key configurada, Vulpy ejecuta automáticamente en **modo determinista offline** (SAST + SCA + Secrets + ASVS + parches deterministas verificados + Security Gate).

---

## 🛠️ Uso CLI

```bash
# Escaneo rápido de una carpeta (genera vulpy-report.md)
vulpy scan ./examples/vulnerable_app --no-fail

# Escaneo completo con todos los reportes (Markdown, HTML audit, JSON, SARIF)
vulpy scan ./mi_proyecto --fail-on HIGH --format md,html,json,sarif --output-dir ./reports

# Informe Ejecutivo marca blanca listo para imprimir a PDF (auditorías a clientes)
vulpy scan ./mi_proyecto --format html,md,sarif --output-dir ./entrega \
  --brand "Miguel Tejada AppSec" --client "Empresa Cliente SA" \
  --auditor "Miguel Ángel Tejada" --website "https://migueltejada.dev"

# Previsualizar y aplicar parches verificados en sandbox (con PR automático opcional)
vulpy fix ./examples/vulnerable_app --no-llm
vulpy fix ./mi_proyecto --apply --create-pr --base main

# Modo offline determinista (costo $0 en tokens)
vulpy scan ./test_repo --no-llm --fail-on HIGH

# Elegir proveedor LLM e idioma explícitamente
vulpy scan ./mi_proyecto --provider groq --lang es --fail-on CRITICAL

# También funciona vía main.py
python main.py scan ./test_repo --no-fail
```

### Códigos de salida (CI/CD Gate)
- `0` -> **PASS** (0 hallazgos con severidad `>= --fail-on`)
- `1` -> **FAIL** (al menos 1 hallazgo bloqueante)

---

## ⚙️ GitHub Actions CI/CD

El workflow incluido en `.github/workflows/security-scan.yml` ejecuta automáticamente en cada push y Pull Request:
1. Suite de tests (`pytest -v`).
2. Auto-escaneo de `vulpy/` con Security Gate (`--fail-on HIGH`).
3. Verificación de detección sobre `test_repo/malo.py` (confirma que el gate bloquea código vulnerable).
4. Subida de artefactos (`md`, `html`, `json`, `sarif`), carga en **GitHub Code Scanning (SARIF)** y comentario automático en el PR.

Secrets soportados en el repositorio: `GROQ_API_KEY` (recomendado) u `OPENAI_API_KEY`.

---

## 🧪 Tests

```bash
pytest -v
```

---

## 🖼️ Demo

![Demo Vulpy](./docs/vulpy-demo.png)

---

## 📄 Licencia

MIT — Autor: [Miguel Tejada](https://github.com/Migueltejada86)