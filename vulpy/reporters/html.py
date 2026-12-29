"""Client-ready, white-label print-to-PDF HTML executive security audit report."""

from __future__ import annotations

from collections import defaultdict
from html import escape

from vulpy.models import ScanReport

SEV_COLOR = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#ca8a04",
    "LOW": "#2563eb",
    "INFO": "#64748b",
}

GRADE_COLOR = {
    "A": "#15803d",
    "B": "#0284c7",
    "C": "#ca8a04",
    "D": "#ea580c",
    "F": "#dc2626",
}


def _build_owasp_matrix(report: ScanReport) -> str:
    if not report.findings:
        return ""
    grouped: dict[str, dict] = defaultdict(lambda: {"count": 0, "asvs": set(), "max_sev": "INFO"})
    sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    for ef in report.findings:
        f = ef.finding
        categories = f.owasp or ["Unmapped / General Security"]
        for cat in categories:
            bucket = grouped[cat]
            bucket["count"] += 1
            for ctrl in f.asvs_controls:
                bucket["asvs"].add(ctrl.item)
            if sev_order.get(f.severity.value, 0) > sev_order.get(bucket["max_sev"], 0):
                bucket["max_sev"] = f.severity.value

    rows = []
    for cat, data in sorted(grouped.items(), key=lambda kv: (-sev_order.get(kv[1]["max_sev"], 0), -kv[1]["count"])):
        color = SEV_COLOR.get(data["max_sev"], "#334155")
        asvs_list = ", ".join(sorted(data["asvs"])) or "—"
        rows.append(
            f"<tr><td>{escape(cat)}</td>"
            f"<td><span class='badge' style='background:{color}'>{escape(data['max_sev'])}</span></td>"
            f"<td><strong>{data['count']}</strong></td>"
            f"<td><code>{escape(asvs_list)}</code></td></tr>"
        )
    return f"""
    <section class="panel">
      <h2>OWASP Top 10 &amp; ASVS 4.0 Compliance Summary</h2>
      <table>
        <thead><tr><th>OWASP Category</th><th>Max Severity</th><th>Findings</th><th>ASVS 4.0 Controls</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
      </table>
    </section>
    """


def render_html(report: ScanReport) -> str:
    s = report.summary
    sc = report.security_score
    meta = report.audit_meta

    gate_bg = "#16a34a" if report.gate.status == "PASS" else "#dc2626"
    grade_bg = GRADE_COLOR.get(sc.grade, "#334155")
    brand = meta.brand_name or "Vulpy AppSec"
    client_line = f"Client: <strong>{escape(meta.client_name)}</strong> · " if meta.client_name else ""
    auditor_line = f"Auditor: <strong>{escape(meta.auditor_name)}</strong> · " if meta.auditor_name else ""

    finding_cards: list[str] = []
    for idx, ef in enumerate(report.findings, start=1):
        f = ef.finding
        color = SEV_COLOR.get(f.severity.value, "#334155")
        cwes = escape(", ".join(f.cwe) or "N/A")
        owasp = escape(", ".join(f.owasp) or "N/A")
        asvs = escape(", ".join(f"{c.item} ({'/'.join(c.levels)})" for c in f.asvs_controls) or "N/A")

        exp_html = ""
        if ef.explanation:
            exp_html = f"""
            <div class="grid-2">
              <div><strong>Exploit Scenario:</strong><p>{escape(ef.explanation.exploit_scenario)}</p></div>
              <div><strong>Business Impact:</strong><p>{escape(ef.explanation.impact)}</p></div>
            </div>
            <p><strong>Remediation Rule:</strong> {escape(ef.explanation.prevention_rule)}</p>
            """

        patch_html = ""
        if ef.patch and ef.patch.diff:
            ver_badge = ""
            if ef.patch.verification.syntax_valid and ef.patch.verification.sast_clean:
                ver_badge = '<span class="badge verified">VERIFIED IN SANDBOX</span>'
            patch_html = f"""
            <div class="code-block">
              <div class="code-title">Suggested Patch {ver_badge}</div>
              <pre>{escape(ef.patch.diff)}</pre>
            </div>
            """

        finding_cards.append(
            f"""
            <article class="finding">
              <div class="finding-head">
                <h3>{idx}. {escape(f.title)}</h3>
                <span class="badge" style="background:{color}">{escape(f.severity.value)}</span>
              </div>
              <div class="meta">
                <span><strong>Location:</strong> <code>{escape(f.file_path)}:{f.line}</code></span>
                <span><strong>Category:</strong> {escape(f.category.value)}</span>
                <span><strong>CWE:</strong> {cwes}</span>
                <span><strong>OWASP:</strong> {owasp}</span>
                <span><strong>ASVS 4.0:</strong> {asvs}</span>
              </div>
              <p>{escape(ef.explanation.summary if ef.explanation else f.message)}</p>
              {exp_html}
              {patch_html}
            </article>
            """
        )

    findings_section = (
        "\n".join(finding_cards)
        if finding_cards
        else '<div class="empty">✅ No active vulnerabilities detected.</div>'
    )

    sbom_rows = "\n".join(
        f"<tr><td>{escape(c.name)}</td><td><code>{escape(c.version)}</code></td><td><code>{escape(c.purl)}</code></td></tr>"
        for c in report.sbom_components[:50]
    )
    sbom_section = (
        f"""
        <section class="panel">
          <h2>Software Bill of Materials (SBOM — {len(report.sbom_components)} components)</h2>
          <table>
            <thead><tr><th>Package</th><th>Version</th><th>PURL</th></tr></thead>
            <tbody>{sbom_rows}</tbody>
          </table>
        </section>
        """
        if report.sbom_components
        else ""
    )

    footer_parts = [f"{escape(brand)}", f"Vulpy v{escape(report.tool_version)}"]
    if meta.contact_email:
        footer_parts.append(escape(meta.contact_email))
    if meta.website:
        footer_parts.append(escape(meta.website))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escape(brand)} — Security Audit Report ({escape(meta.client_name or report.target)})</title>
  <style>
    :root {{ --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569; --border: #e2e8f0; }}
    * {{ box-sizing: border-box; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 980px; margin: 0 auto; }}
    header {{ display: flex; justify-content: space-between; align-items: center; gap: 16px; background: linear-gradient(135deg, #0f172a, #1e293b); color: #fff; padding: 26px 30px; border-radius: 14px; margin-bottom: 22px; }}
    header .brand {{ font-size: 12px; text-transform: uppercase; letter-spacing: .12em; color: #38bdf8; font-weight: 700; margin-bottom: 6px; }}
    header h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
    header .sub {{ color: #cbd5e1; font-size: 13px; }}
    .header-right {{ display: flex; align-items: center; gap: 12px; flex-shrink: 0; }}
    .grade-box {{ background: {grade_bg}; color: #fff; width: 64px; height: 64px; border-radius: 12px; display: flex; flex-direction: column; align-items: center; justify-content: center; }}
    .grade-box .g {{ font-size: 28px; font-weight: 800; line-height: 1; }}
    .grade-box .s {{ font-size: 11px; opacity: .9; }}
    .gate {{ background: {gate_bg}; color: #fff; font-weight: 700; padding: 10px 16px; border-radius: 10px; font-size: 14px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 22px; }}
    .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px; text-align: center; }}
    .kpi .num {{ font-size: 22px; font-weight: 800; }}
    .kpi .lbl {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-top: 2px; }}
    .panel {{ margin-bottom: 24px; page-break-inside: avoid; }}
    h2 {{ font-size: 17px; margin: 0 0 12px 0; }}
    .finding {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; page-break-inside: avoid; }}
    .finding-head {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
    .finding-head h3 {{ margin: 0; font-size: 16px; }}
    .badge {{ color: #fff; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; display: inline-block; }}
    .badge.verified {{ background: #15803d; margin-left: 8px; }}
    .meta {{ display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; color: var(--muted); margin: 10px 0; }}
    .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; background: #f8fafc; padding: 12px; border-radius: 8px; margin: 10px 0; }}
    .grid-2 p {{ margin: 4px 0 0 0; font-size: 13px; }}
    .code-block {{ margin-top: 10px; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }}
    .code-title {{ background: #f1f5f9; padding: 6px 12px; font-size: 12px; font-weight: 600; }}
    pre {{ margin: 0; padding: 12px; background: #0f172a; color: #e2e8f0; overflow-x: auto; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 13px; }}
    th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); }}
    th {{ background: #f1f5f9; }}
    .empty {{ background: #f0fdf4; border: 1px solid #bbf7d0; color: #166534; padding: 20px; border-radius: 10px; font-weight: 600; }}
    footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--border); }}
    @media print {{ body {{ background: #fff; padding: 0; }} header, .grade-box, .gate, .badge {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }} }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="brand">{escape(brand)} · Confidential Security Audit</div>
        <h1>Application Security &amp; Compliance Report</h1>
        <div class="sub">{client_line}{auditor_line}Target: <code>{escape(report.target)}</code> · {escape(report.timestamp[:10])}</div>
      </div>
      <div class="header-right">
        <div class="grade-box"><div class="g">{escape(sc.grade)}</div><div class="s">{sc.score}/100</div></div>
        <div class="gate">GATE: {escape(report.gate.status)}</div>
      </div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="num">{s.total_findings}</div><div class="lbl">Findings</div></div>
      <div class="kpi"><div class="num" style="color:#dc2626">{s.by_severity.get('CRITICAL', 0)}</div><div class="lbl">Critical</div></div>
      <div class="kpi"><div class="num" style="color:#ea580c">{s.by_severity.get('HIGH', 0)}</div><div class="lbl">High</div></div>
      <div class="kpi"><div class="num" style="color:#15803d">{s.verified_patches}</div><div class="lbl">Verified Fixes</div></div>
      <div class="kpi"><div class="num">{sc.estimated_remediation_hours}h</div><div class="lbl">Est. Effort</div></div>
      <div class="kpi"><div class="num" style="color:#0284c7">-{sc.hours_saved_by_autofix}h</div><div class="lbl">Saved Auto-Fix</div></div>
    </div>

    {_build_owasp_matrix(report)}

    <section class="panel">
      <h2>Detailed Technical Findings ({s.total_findings})</h2>
      {findings_section}
    </section>

    {sbom_section}

    <footer>{" · ".join(footer_parts)} · OWASP Top 10 (2021) &amp; ASVS 4.0 Mapped</footer>
  </div>
</body>
</html>
"""
