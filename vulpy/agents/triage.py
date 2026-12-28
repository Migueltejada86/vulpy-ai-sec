"""Agent 1 — Triage: deduplication, prioritization, and optional LLM false-positive filtering."""

from __future__ import annotations

import json

from vulpy.llm import LLMClient
from vulpy.models import Finding, FindingCategory


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate overlapping findings on the same file/line/category, keeping highest severity."""
    buckets: dict[tuple[str, int, str, str], Finding] = {}
    for f in findings:
        cwe_key = f.cwe[0] if f.cwe else f.rule_id
        if f.category == FindingCategory.SCA:
            key = (f.file_path, f.line, f.category.value, f"{f.package_name}:{f.cve or f.rule_id}")
        else:
            key = (f.file_path, f.line, f.category.value, cwe_key)

        existing = buckets.get(key)
        if existing is None or f.severity.rank > existing.severity.rank:
            buckets[key] = f

    return sorted(
        buckets.values(),
        key=lambda item: (-item.severity.rank, item.file_path, item.line, item.rule_id),
    )


def triage_findings(
    findings: list[Finding],
    llm: LLMClient,
    max_llm_items: int = 15,
) -> tuple[list[Finding], int]:
    """Deduplicate and optionally ask LLM to flag obvious false positives."""
    deduped = deduplicate_findings(findings)
    if not deduped or not llm.enabled:
        return deduped, 0

    candidates = [f for f in deduped if f.category == FindingCategory.SAST][:max_llm_items]
    if not candidates:
        return deduped, 0

    compact = [
        {
            "id": f.id,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "file": f.file_path,
            "line": f.line,
            "message": f.message,
            "snippet": f.code_snippet[:400],
        }
        for f in candidates
    ]

    system_prompt = (
        "You are a senior Application Security Engineer performing SAST triage. "
        "Return ONLY valid JSON: an array of objects "
        '[{"id": "<id>", "is_false_positive": false, "reason": "<short reason>"}]. '
        "Only mark is_false_positive=true if the snippet is clearly safe (e.g., dead code, comment, "
        "hardcoded safe literal with no untrusted input, or test fixture explicitly asserting safety)."
    )
    user_prompt = f"Review these SAST findings:\n{json.dumps(compact, ensure_ascii=False)}"
    parsed = llm.complete_json("triage", system_prompt, user_prompt)

    fp_count = 0
    if isinstance(parsed, list):
        decisions = {
            str(item.get("id")): item for item in parsed if isinstance(item, dict) and item.get("id")
        }
        active: list[Finding] = []
        for f in deduped:
            decision = decisions.get(f.id)
            if decision and decision.get("is_false_positive") is True:
                f.is_false_positive = True
                f.triage_reason = str(decision.get("reason", "Marked as false positive by LLM triage."))
                fp_count += 1
            else:
                if decision and decision.get("reason"):
                    f.triage_reason = str(decision.get("reason"))
                active.append(f)
        return active, fp_count

    return deduped, 0
