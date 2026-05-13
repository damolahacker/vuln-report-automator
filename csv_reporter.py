"""
csv_reporter.py
---------------
Exports processed vulnerability findings to CSV for ingestion into
Excel, Power BI, ServiceNow, or SIEM platforms.
"""

import csv


FIELDS = [
    "cve_id", "title", "asset_ip", "asset_hostname", "asset_env",
    "severity", "cvss_score", "epss_score", "composite_risk_score",
    "risk_tier", "sla_status", "days_open", "days_until_sla_breach",
    "shadow_it", "scanner_sources", "source", "solution",
    "first_seen", "os", "port"
]


class CSVReporter:
    def __init__(self, vulns: list):
        self.vulns = vulns

    def generate(self, output_path: str):
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
            writer.writeheader()
            for v in self.vulns:
                row = {k: v.get(k, "") for k in FIELDS}
                # Flatten scanner_sources list to string
                if isinstance(row.get("scanner_sources"), list):
                    row["scanner_sources"] = " | ".join(row["scanner_sources"])
                writer.writerow(row)
