"""SARIF 2.1.0 reporter for native GitHub Code Scanning / Security tab integration."""

from __future__ import annotations

import json

from vulpy.models import ScanReport, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: ScanReport) -> str:
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for ef in report.findings:
        f = ef.finding
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.message},
                "properties": {
                    "tags": [*f.cwe, *f.owasp, f.category.value],
                    "security-severity": (
                        "9.5" if f.severity == Severity.CRITICAL
                        else "8.0" if f.severity == Severity.HIGH
                        else "5.5" if f.severity == Severity.MEDIUM
                        else "3.0"
                    ),
                },
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": ef.explanation.summary if ef.explanation else f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {
                                "startLine": max(1, f.line),
                                "endLine": max(1, f.end_line or f.line),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.id},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Vulpy AI Security Scanner",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/Migueltejada86/vulpy-ai-sec",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
