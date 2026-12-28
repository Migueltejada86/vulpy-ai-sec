"""Tests for models, OWASP ASVS 4.0 lookup, and cache."""

from pathlib import Path

from vulpy.asvs import lookup_asvs_for_cwes, lookup_owasp_for_cwes
from vulpy.cache import ResponseCache
from vulpy.llm import extract_json
from vulpy.models import Severity


def test_severity_normalization_and_ranking():
    assert Severity.from_raw("ERROR") == Severity.HIGH
    assert Severity.from_raw("WARNING") == Severity.MEDIUM
    assert Severity.from_raw("critical") == Severity.CRITICAL
    assert Severity.from_raw(5) == Severity.CRITICAL
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.LOW.rank


def test_asvs_and_owasp_deterministic_lookup():
    controls = lookup_asvs_for_cwes(["CWE-78"])
    assert len(controls) >= 1
    assert controls[0].item.startswith("V")

    owasp = lookup_owasp_for_cwes(["CWE-89", "CWE-798"])
    assert "A03:2021-Injection" in owasp
    assert "A07:2021-Identification and Authentication Failures" in owasp


def test_response_cache_roundtrip(tmp_path: Path):
    cache = ResponseCache(tmp_path / "cache", enabled=True)
    assert cache.get("explain", "groq:llama", "payload1") is None
    cache.set("explain", "groq:llama", "payload1", {"summary": "ok"})
    assert cache.get("explain", "groq:llama", "payload1") == {"summary": "ok"}


def test_extract_json_handles_fences_and_prose():
    raw = 'Here is the result:\n```json\n{"status": "ok", "count": 2}\n```\nDone.'
    assert extract_json(raw) == {"status": "ok", "count": 2}
    assert extract_json('Result: [{"id": "1"}]') == [{"id": "1"}]
