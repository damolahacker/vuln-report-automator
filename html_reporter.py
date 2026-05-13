"""
html_reporter.py
----------------
Generates a professional, dark-themed HTML vulnerability report.
Includes executive summary metrics, SLA breach indicators, shadow IT flags,
risk tier badges, and multi-scanner source tracking.
"""

from datetime import datetime


SEVERITY_COLORS = {
    "critical": "#e74c3c",
    "high": "#e67e22",
    "medium": "#f1c40f",
    "low": "#27ae60",
}

SLA_COLORS = {
    "BREACHED": "#e74c3c",
    "CRITICAL_RISK": "#e74c3c",
    "AT_RISK": "#e67e22",
    "ON_TRACK": "#27ae60",
    "UNKNOWN": "#7f8c8d",
}

TIER_COLORS = {
    "TIER-1 IMMEDIATE": "#e74c3c",
    "TIER-2 URGENT": "#e67e22",
    "TIER-3 SCHEDULED": "#f1c40f",
    "TIER-4 BACKLOG": "#27ae60",
}


class HTMLReporter:
    def __init__(self, vulns: list, config: dict):
        self.vulns = vulns
        self.config = config

    def generate(self, output_path: str):
        html = self._build_html()
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

    def _build_html(self) -> str:
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
        total = len(self.vulns)
        critical = sum(1 for v in self.vulns if v.get("severity", "").lower() == "critical")
        high = sum(1 for v in self.vulns if v.get("severity", "").lower() == "high")
        breached = sum(1 for v in self.vulns if v.get("sla_status") == "BREACHED")
        shadow = sum(1 for v in self.vulns if v.get("shadow_it"))
        tier1 = sum(1 for v in self.vulns if v.get("risk_tier", "").startswith("TIER-1"))

        rows = ""
        for v in self.vulns:
            sev = v.get("severity", "medium").lower()
            sev_color = SEVERITY_COLORS.get(sev, "#7f8c8d")
            sla = v.get("sla_status", "UNKNOWN")
            sla_color = SLA_COLORS.get(sla, "#7f8c8d")
            tier = v.get("risk_tier", "N/A")
            tier_color = TIER_COLORS.get(tier, "#7f8c8d")
            shadow_badge = '<span style="color:#e74c3c;font-weight:bold;">&#9888; SHADOW IT</span>' if v.get("shadow_it") else ""
            sources = ", ".join(v.get("scanner_sources", [v.get("source", "unknown")]))
            days_open = v.get("days_open", "N/A")
            days_breach = v.get("days_until_sla_breach", "N/A")
            if isinstance(days_breach, (int, float)):
                days_breach_display = f'<span style="color:{sla_color}">{days_breach}d</span>'
            else:
                days_breach_display = "N/A"

            rows += f"""
            <tr>
                <td><code style="font-size:11px;">{v.get('cve_id','N/A')}</code></td>
                <td style="max-width:220px;font-size:12px;">{v.get('title','N/A')[:80]}...</td>
                <td><code style="font-size:11px;">{v.get('asset_ip','')}</code><br>
                    <span style="color:#95a5a6;font-size:10px;">{v.get('asset_hostname','')}</span>
                    {shadow_badge}
                </td>
                <td><span style="color:{sev_color};font-weight:bold;text-transform:uppercase;">{sev}</span></td>
                <td style="text-align:center;font-weight:bold;">{v.get('cvss_score','')}</td>
                <td style="text-align:center;">{v.get('epss_score','')}</td>
                <td><span style="color:{tier_color};font-weight:bold;font-size:11px;">{tier}</span></td>
                <td style="text-align:center;font-weight:bold;font-size:18px;color:{tier_color};">
                    {v.get('composite_risk_score','N/A')}
                </td>
                <td><span style="color:{sla_color};font-weight:bold;">{sla}</span><br>
                    <span style="font-size:10px;color:#95a5a6;">{days_open}d open | breach: {days_breach_display}</span>
                </td>
                <td style="font-size:10px;color:#95a5a6;">{sources}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Vulnerability Management Report — {now}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #c9d1d9; padding: 24px; }}
  h1 {{ font-size: 22px; color: #58a6ff; margin-bottom: 4px; }}
  .subtitle {{ color: #8b949e; font-size: 13px; margin-bottom: 28px; }}
  .metrics {{ display: flex; gap: 16px; margin-bottom: 28px; flex-wrap: wrap; }}
  .metric-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px 24px; min-width: 120px; }}
  .metric-card .label {{ font-size: 11px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.5px; }}
  .metric-card .value {{ font-size: 28px; font-weight: bold; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; background: #161b22; border-radius: 8px; overflow: hidden; }}
  thead tr {{ background: #21262d; }}
  th {{ padding: 10px 12px; text-align: left; color: #8b949e; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 1px solid #30363d; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
  tr:hover td {{ background: #1c2128; }}
  .section-title {{ font-size: 14px; color: #58a6ff; margin: 24px 0 12px; font-weight: 600; }}
  footer {{ margin-top: 32px; font-size: 11px; color: #484f58; }}
</style>
</head>
<body>
<h1>&#x1F6E1; Vulnerability Management Report</h1>
<div class="subtitle">Generated: {now} &nbsp;|&nbsp; vuln-report-automator v1.0 &nbsp;|&nbsp; Sources: Tenable · Qualys · Rapid7</div>

<div class="metrics">
  <div class="metric-card"><div class="label">Total Findings</div><div class="value" style="color:#58a6ff">{total}</div></div>
  <div class="metric-card"><div class="label">Critical</div><div class="value" style="color:#e74c3c">{critical}</div></div>
  <div class="metric-card"><div class="label">High</div><div class="value" style="color:#e67e22">{high}</div></div>
  <div class="metric-card"><div class="label">SLA Breached</div><div class="value" style="color:#e74c3c">{breached}</div></div>
  <div class="metric-card"><div class="label">Shadow IT</div><div class="value" style="color:#e67e22">{shadow}</div></div>
  <div class="metric-card"><div class="label">Tier-1 Immediate</div><div class="value" style="color:#e74c3c">{tier1}</div></div>
</div>

<div class="section-title">&#x26A0; Prioritized Findings (by Composite Risk Score)</div>
<table>
  <thead>
    <tr>
      <th>CVE</th>
      <th>Title</th>
      <th>Asset</th>
      <th>Severity</th>
      <th>CVSS</th>
      <th>EPSS</th>
      <th>Risk Tier</th>
      <th>Risk Score</th>
      <th>SLA Status</th>
      <th>Scanners</th>
    </tr>
  </thead>
  <tbody>
    {rows}
  </tbody>
</table>

<footer>
  vuln-report-automator &nbsp;|&nbsp; github.com/your-handle/vuln-report-automator &nbsp;|&nbsp;
  Risk Score = CVSS × (1 + EPSS) × Asset Criticality Multiplier, normalized 0–100
</footer>
</body>
</html>"""
