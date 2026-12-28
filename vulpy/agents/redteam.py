"""Agent 6 — Red Team & Security Gate: deterministic CI/CD gate + risk prioritization."""

from __future__ import annotations

from vulpy.models import EnrichedFinding, GateDecision, Severity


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
