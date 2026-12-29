"""Agent 6 — Red Team, Package-Aware Security Scoring & CI/CD Gate."""

from __future__ import annotations

from vulpy.models import (
    EnrichedFinding,
    FindingCategory,
    GateDecision,
    SecurityScore,
    Severity,
)

SEVERITY_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

SCA_PACKAGE_PENALTY = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_BASE_HOURS = {
    Severity.CRITICAL: 4.0,
    Severity.HIGH: 2.0,
    Severity.MEDIUM: 1.0,
    Severity.LOW: 0.5,
    Severity.INFO: 0.25,
}


def calculate_security_score(enriched_findings: list[EnrichedFinding]) -> SecurityScore:
    """Compute a realistic 0-100 posture score and package-grouped SCA remediation effort."""
    penalty = 0
    total_hours = 0.0
    saved_hours = 0.0

    # Group SCA findings by unique package so 1 outdated package with 30 CVEs
    # counts as 1 package upgrade instead of 60h of manual work.
    sca_by_pkg: dict[str, list[EnrichedFinding]] = {}
    non_sca: list[EnrichedFinding] = []
    for ef in enriched_findings:
        if ef.finding.category == FindingCategory.SCA:
            pkg_key = (ef.finding.package_name or ef.finding.rule_id).lower()
            sca_by_pkg.setdefault(pkg_key, []).append(ef)
        else:
            non_sca.append(ef)

    for ef in non_sca:
        penalty += SEVERITY_PENALTY.get(ef.finding.severity, 0)
        base = SEVERITY_BASE_HOURS.get(ef.finding.severity, 0.5)
        verified = bool(
            ef.patch
            and ef.patch.verification.syntax_valid
            and ef.patch.verification.sast_clean is True
        )
        if verified:
            saved = round(base * 0.6, 2)
            saved_hours += saved
            total_hours += round(base - saved, 2)
        else:
            total_hours += base

    for _pkg, pkg_findings in sca_by_pkg.items():
        max_sev = max((ef.finding.severity for ef in pkg_findings), key=lambda s: s.rank)
        penalty += SCA_PACKAGE_PENALTY.get(max_sev, 4)
        # Upgrading 1 package takes ~0.5h + small testing overhead, capped at 1.5h/pkg
        pkg_hours = min(1.5, 0.5 + 0.05 * max(0, len(pkg_findings) - 1))
        total_hours += pkg_hours

    score = max(0, 100 - penalty)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    has_critical = any(ef.finding.severity == Severity.CRITICAL for ef in enriched_findings)
    has_high = any(ef.finding.severity == Severity.HIGH for ef in enriched_findings)
    if has_critical or score < 40:
        risk_level = "CRITICAL"
    elif has_high or score < 70:
        risk_level = "HIGH"
    elif enriched_findings:
        risk_level = "MODERATE"
    else:
        risk_level = "LOW"

    return SecurityScore(
        score=score,
        grade=grade,
        risk_level=risk_level,
        estimated_remediation_hours=round(total_hours, 1),
        hours_saved_by_autofix=round(saved_hours, 1),
    )


def evaluate_gate(
    enriched_findings: list[EnrichedFinding],
    fail_on: Severity = Severity.HIGH,
) -> GateDecision:
    """Deterministically evaluate CI/CD security gate without fragile text matching."""
    blocking = [
        ef for ef in enriched_findings if ef.finding.severity.rank >= fail_on.rank
    ]
    top_risks = [
        f"[{ef.finding.severity.value}] {ef.finding.title} ({ef.finding.file_path}:{ef.finding.line})"
        for ef in enriched_findings[:5]
    ]

    if blocking:
        return GateDecision(
            status="FAIL",
            fail_on=fail_on,
            blocking_count=len(blocking),
            reason=(
                f"Security gate FAILED: found {len(blocking)} finding(s) at or above "
                f"severity threshold {fail_on.value}."
            ),
            top_risks=top_risks,
        )

    return GateDecision(
        status="PASS",
        fail_on=fail_on,
        blocking_count=0,
        reason=(
            f"Security gate PASSED: 0 findings at or above severity threshold {fail_on.value} "
            f"({len(enriched_findings)} lower-severity finding(s) reported)."
        ),
        top_risks=top_risks,
    )
