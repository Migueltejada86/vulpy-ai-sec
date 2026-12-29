"""Agent 1 — Triage: multiline deduplication, prioritization, and optional LLM FP filtering."""

from __future__ import annotations

import json

from vulpy.llm import LLMClient
from vulpy.models import Finding, FindingCategory


def _lines_overlap_or_near(a: Finding, b: Finding, window: int = 3) -> bool:
    a_start = a.line
    a_end = a.end_line or a.line
    b_start = b.line
    b_end = b.end_line or b.line
    return not (a_end + window < b_start or b_end + window < a_start)


def _merge_findings(primary: Finding, secondary: Finding) -> Finding:
    """Keep the higher-priority finding while preserving union of CWE/OWASP/ASVS metadata."""
    cwes = list(dict.fromkeys([*primary.cwe, *secondary.cwe]))
    owasp = list(dict.fromkeys([*primary.owasp, *secondary.owasp]))
    asvs_by_item = {c.item: c for c in [*primary.asvs_controls, *secondary.asvs_controls]}
    return primary.model_copy(
        update={
            "cwe": cwes,
            "owasp": owasp,
            "asvs_controls": list(asvs_by_item.values())[:5],
            "end_line": max(primary.end_line or primary.line, secondary.end_line or secondary.line),
        }
    )


def deduplicate_findings(findings: list[Finding], line_window: int = 3) -> list[Finding]:
    """Deduplicate overlapping/nearby findings (e.g. multiline calls flagged by 2 rules)."""
    sca_buckets: dict[tuple[str, str, str], Finding] = {}
    code_findings: list[Finding] = []

    for f in findings:
        if f.category == FindingCategory.SCA:
            key = (f.file_path, (f.package_name or "").lower(), (f.cve or f.rule_id).upper())
            existing = sca_buckets.get(key)
            if existing is None or f.severity.rank > existing.severity.rank:
                sca_buckets[key] = f
        else:
            code_findings.append(f)

    # Sort deterministically before merging multiline clusters
    code_findings.sort(key=lambda item: (item.file_path, item.line, -item.severity.rank, item.rule_id))
    merged_code: list[Finding] = []

    for f in code_findings:
        f_cwe = f.cwe[0] if f.cwe else f.rule_id
        matched_idx: int | None = None
        for idx, prev in enumerate(merged_code):
            prev_cwe = prev.cwe[0] if prev.cwe else prev.rule_id
            if (
                prev.file_path == f.file_path
                and prev.category == f.category
                and prev_cwe == f_cwe
                and _lines_overlap_or_near(prev, f, window=line_window)
            ):
                matched_idx = idx
                break

        if matched_idx is None:
            merged_code.append(f)
        else:
            existing = merged_code[matched_idx]
            # Prefer higher severity; on tie, prefer rule with more specific line or bundled rule
            if f.severity.rank > existing.severity.rank:
                merged_code[matched_idx] = _merge_findings(f, existing)
            else:
                merged_code[matched_idx] = _merge_findings(existing, f)

    combined = [*merged_code, *sca_buckets.values()]
    return sorted(
        combined,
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
