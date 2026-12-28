"""Deterministic OWASP Top 10 (2021) and OWASP ASVS 4.0 lookup table."""

from __future__ import annotations

import csv
import re
from functools import lru_cache
from pathlib import Path

from vulpy.models import ASVSControl

DATA_FILE = Path(__file__).parent / "data" / "owasp-asvs-4.0.csv"

# High-precision CWE -> OWASP Top 10 2021 mapping
CWE_TO_OWASP_2021: dict[str, str] = {
    "CWE-22": "A01:2021-Broken Access Control",
    "CWE-23": "A01:2021-Broken Access Control",
    "CWE-200": "A01:2021-Broken Access Control",
    "CWE-284": "A01:2021-Broken Access Control",
    "CWE-285": "A01:2021-Broken Access Control",
    "CWE-639": "A01:2021-Broken Access Control",
    "CWE-259": "A02:2021-Cryptographic Failures",
    "CWE-321": "A02:2021-Cryptographic Failures",
    "CWE-326": "A02:2021-Cryptographic Failures",
    "CWE-327": "A02:2021-Cryptographic Failures",
    "CWE-328": "A02:2021-Cryptographic Failures",
    "CWE-330": "A02:2021-Cryptographic Failures",
    "CWE-798": "A07:2021-Identification and Authentication Failures",
    "CWE-20": "A03:2021-Injection",
    "CWE-74": "A03:2021-Injection",
    "CWE-77": "A03:2021-Injection",
    "CWE-78": "A03:2021-Injection",
    "CWE-79": "A03:2021-Injection",
    "CWE-89": "A03:2021-Injection",
    "CWE-94": "A03:2021-Injection",
    "CWE-95": "A03:2021-Injection",
    "CWE-943": "A03:2021-Injection",
    "CWE-209": "A04:2021-Insecure Design",
    "CWE-16": "A05:2021-Security Misconfiguration",
    "CWE-215": "A05:2021-Security Misconfiguration",
    "CWE-489": "A05:2021-Security Misconfiguration",
    "CWE-611": "A05:2021-Security Misconfiguration",
    "CWE-1035": "A06:2021-Vulnerable and Outdated Components",
    "CWE-1104": "A06:2021-Vulnerable and Outdated Components",
    "CWE-287": "A07:2021-Identification and Authentication Failures",
    "CWE-306": "A07:2021-Identification and Authentication Failures",
    "CWE-384": "A07:2021-Identification and Authentication Failures",
    "CWE-502": "A08:2021-Software and Data Integrity Failures",
    "CWE-829": "A08:2021-Software and Data Integrity Failures",
    "CWE-117": "A09:2021-Security Logging and Monitoring Failures",
    "CWE-532": "A09:2021-Security Logging and Monitoring Failures",
    "CWE-918": "A10:2021-Server-Side Request Forgery (SSRF)",
}


def normalize_cwe(raw: str) -> str:
    match = re.search(r"(\d+)", str(raw))
    return f"CWE-{match.group(1)}" if match else str(raw).strip().upper()


@lru_cache(maxsize=1)
def _load_asvs_by_cwe() -> dict[str, list[ASVSControl]]:
    index: dict[str, list[ASVSControl]] = {}
    if not DATA_FILE.exists():
        return index
    with DATA_FILE.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            raw_cwe = (row.get("CWE") or "").strip()
            if not raw_cwe:
                continue
            levels = [lvl for lvl in ("L1", "L2", "L3") if (row.get(lvl) or "").strip()]
            control = ASVSControl(
                item=f"V{(row.get('Item') or '').strip()}",
                section=(row.get("Name") or row.get("Section") or "").strip(),
                description=(row.get("Description") or "").strip(),
                levels=levels,
            )
            for num in re.findall(r"\d+", raw_cwe):
                key = f"CWE-{num}"
                index.setdefault(key, []).append(control)
    return index


def lookup_asvs_for_cwes(cwes: list[str], limit: int = 3) -> list[ASVSControl]:
    index = _load_asvs_by_cwe()
    seen: set[str] = set()
    results: list[ASVSControl] = []
    for raw in cwes:
        key = normalize_cwe(raw)
        for ctrl in index.get(key, []):
            if ctrl.item not in seen:
                seen.add(ctrl.item)
                results.append(ctrl)
                if len(results) >= limit:
                    return results
    return results


def lookup_owasp_for_cwes(cwes: list[str]) -> list[str]:
    seen: set[str] = set()
    results: list[str] = []
    for raw in cwes:
        key = normalize_cwe(raw)
        owasp = CWE_TO_OWASP_2021.get(key)
        if owasp and owasp not in seen:
            seen.add(owasp)
            results.append(owasp)
    return results
