"""Core AppSec pipeline orchestrator."""

from __future__ import annotations

import time
from collections import Counter

from vulpy import __version__
from vulpy.agents.explainer import explain_finding
from vulpy.agents.patcher import propose_patch
from vulpy.agents.redteam import calculate_security_score, evaluate_gate
from vulpy.agents.tester import generate_test
from vulpy.agents.triage import triage_findings
from vulpy.agents.verifier import verify_patch
from vulpy.config import VulpyConfig
from vulpy.llm import LLMClient
from vulpy.models import (
    EnrichedFinding,
    FindingCategory,
    ScanReport,
    ScanSummary,
    Severity,
)
from vulpy.scanners.sast import run_sast
from vulpy.scanners.sca import run_sca
from vulpy.scanners.secrets import run_secrets_scan


def run_pipeline(config: VulpyConfig) -> ScanReport:
    """Execute full AppSec pipeline: Scanners -> Triage -> Explain -> Patch -> Verify -> Gate."""
    started = time.perf_counter()
    warnings: list[str] = []

    llm = LLMClient(config)
    warnings.extend(llm.warnings)

    # 1. Deterministic Scanners
    sast_findings, sast_warnings = run_sast(config)
    sca_findings, sbom_components, sca_warnings = run_sca(config)
    secret_findings, secret_warnings = run_secrets_scan(config)

    warnings.extend(sast_warnings)
    warnings.extend(sca_warnings)
    warnings.extend(secret_warnings)

    raw_findings = [*sast_findings, *sca_findings, *secret_findings]

    # 2. Triage & Deduplication
    active_findings, filtered_fps = triage_findings(
        raw_findings, llm=llm, max_llm_items=config.max_llm_findings
    )

    # 3. Enrichment: Explain -> Patch -> Test -> Verify
    enriched: list[EnrichedFinding] = []
    verified_patches = 0
    for idx, finding in enumerate(active_findings):
        use_llm_for_item = llm.enabled and idx < config.max_llm_findings
        item_llm = llm if use_llm_for_item else LLMClient(
            config.model_copy(update={"enable_llm": False, "provider": "none"})
        )

        explanation = explain_finding(finding, llm=item_llm, language=config.language)
        patch = propose_patch(finding, target_root=config.target_path, llm=item_llm)
        patch.test_code = generate_test(finding, patch=patch, llm=item_llm)

        if config.enable_patch_verification and patch.patched_code:
            patch.verification = verify_patch(finding, patch)
            if patch.verification.syntax_valid and patch.verification.sast_clean is True:
                verified_patches += 1

        enriched.append(
            EnrichedFinding(
                finding=finding,
                explanation=explanation,
                patch=patch,
            )
        )

    warnings.extend(w for w in llm.warnings if w not in warnings)

    # 4. Deterministic Security Gate & Posture Score
    gate = evaluate_gate(enriched, fail_on=config.fail_on)
    security_score = calculate_security_score(enriched)

    # 5. Summary metrics
    sev_counts = Counter(ef.finding.severity.value for ef in enriched)
    by_severity = {s.value: sev_counts.get(s.value, 0) for s in Severity}
    summary = ScanSummary(
        total_findings=len(enriched),
        sast_count=sum(1 for ef in enriched if ef.finding.category == FindingCategory.SAST),
        sca_count=sum(1 for ef in enriched if ef.finding.category == FindingCategory.SCA),
        secret_count=sum(1 for ef in enriched if ef.finding.category == FindingCategory.SECRET),
        filtered_false_positives=filtered_fps,
        by_severity=by_severity,
        verified_patches=verified_patches,
        sbom_components=len(sbom_components),
        llm_provider=llm.provider,
        llm_model=llm.model,
        duration_seconds=round(time.perf_counter() - started, 2),
    )

    return ScanReport(
        tool_version=__version__,
        target=str(config.target_path),
        audit_meta=config.audit_meta,
        security_score=security_score,
        summary=summary,
        gate=gate,
        findings=enriched,
        sbom_components=sbom_components,
        scanner_warnings=warnings,
    )
