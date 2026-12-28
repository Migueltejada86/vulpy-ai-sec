"""Machine-readable JSON reporter for CI/CD integrations and dashboards."""

from __future__ import annotations

from vulpy.models import ScanReport


def render_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)
