"""Typed Pydantic v2 domain models for Vulpy AppSec pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @classmethod
    def from_raw(cls, value: str | int | None) -> "Severity":
        if value is None:
            return cls.MEDIUM
        if isinstance(value, int):
            if value >= 5:
                return cls.CRITICAL
            if value == 4:
                return cls.HIGH
            if value == 3:
                return cls.MEDIUM
            if value == 2:
                return cls.LOW
            return cls.INFO
        text = str(value).strip().upper()
        mapping = {
            "CRITICAL": cls.CRITICAL,
            "CRIT": cls.CRITICAL,
            "ERROR": cls.HIGH,
            "HIGH": cls.HIGH,
            "ALTO": cls.HIGH,
            "ALTA": cls.HIGH,
            "WARNING": cls.MEDIUM,
            "WARN": cls.MEDIUM,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "MEDIO": cls.MEDIUM,
            "MEDIA": cls.MEDIUM,
            "LOW": cls.LOW,
            "BAJO": cls.LOW,
            "BAJA": cls.LOW,
            "INFO": cls.INFO,
            "NOTE": cls.INFO,
        }
        return mapping.get(text, cls.MEDIUM)


class FindingCategory(str, Enum):
    SAST = "SAST"
    SCA = "SCA"
    SECRET = "SECRET"


class ASVSControl(BaseModel):
    item: str
    section: str
    description: str
    levels: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    category: FindingCategory
    tool: str
    rule_id: str
    title: str
    message: str
    severity: Severity = Severity.MEDIUM
    file_path: str
    line: int = 1
    end_line: Optional[int] = None
    code_snippet: str = ""
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    asvs_controls: list[ASVSControl] = Field(default_factory=list)
    package_name: Optional[str] = None
    package_version: Optional[str] = None
    fixed_versions: list[str] = Field(default_factory=list)
    cve: Optional[str] = None
    is_false_positive: bool = False
    triage_reason: Optional[str] = None


class Explanation(BaseModel):
    summary: str
    exploit_scenario: str
    impact: str
    prevention_rule: str
    source: Literal["llm", "deterministic"] = "deterministic"


class VerificationResult(BaseModel):
    applied: bool = False
    syntax_valid: bool = False
    sast_clean: Optional[bool] = None
    notes: str = ""


class PatchProposal(BaseModel):
    diff: str = ""
    patched_code: str = ""
    rationale: str = ""
    test_code: str = ""
    verification: VerificationResult = Field(default_factory=VerificationResult)
    source: Literal["llm", "deterministic"] = "deterministic"


class EnrichedFinding(BaseModel):
    finding: Finding
    explanation: Optional[Explanation] = None
    patch: Optional[PatchProposal] = None


class SBOMComponent(BaseModel):
    name: str
    version: str = "unknown"
    purl: str = ""


class GateDecision(BaseModel):
    status: Literal["PASS", "FAIL"]
    fail_on: Severity
    blocking_count: int
    reason: str
    top_risks: list[str] = Field(default_factory=list)


class AuditMetadata(BaseModel):
    brand_name: str = "Vulpy AppSec"
    client_name: str = ""
    auditor_name: str = ""
    contact_email: str = ""
    website: str = ""


class SecurityScore(BaseModel):
    score: int = 100
    grade: Literal["A", "B", "C", "D", "F"] = "A"
    risk_level: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"] = "LOW"
    estimated_remediation_hours: float = 0.0
    hours_saved_by_autofix: float = 0.0


class ScanSummary(BaseModel):
    total_findings: int = 0
    sast_count: int = 0
    sca_count: int = 0
    secret_count: int = 0
    filtered_false_positives: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    verified_patches: int = 0
    sbom_components: int = 0
    llm_provider: str = "none"
    llm_model: str = ""
    duration_seconds: float = 0.0


class ScanReport(BaseModel):
    tool_version: str = "2.2.0"
    target: str
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    audit_meta: AuditMetadata = Field(default_factory=AuditMetadata)
    security_score: SecurityScore = Field(default_factory=SecurityScore)
    summary: ScanSummary
    gate: GateDecision
    findings: list[EnrichedFinding] = Field(default_factory=list)
    sbom_components: list[SBOMComponent] = Field(default_factory=list)
    scanner_warnings: list[str] = Field(default_factory=list)
