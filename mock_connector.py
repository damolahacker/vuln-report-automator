"""
mock_connector.py
-----------------
Generates realistic multi-scanner vulnerability data for dry-run/demo mode.
Simulates findings from Tenable, Qualys, and Rapid7 — including deliberate
duplicates to test deduplication logic, shadow IT assets, and SLA breach scenarios.
"""

from datetime import datetime, timedelta
import random


MOCK_VULNS = [
    # --- Critical: Log4Shell (CVE-2021-44228) — still haunting enterprises in 2025 ---
    {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "asset_ip": "10.10.5.22",
        "asset_hostname": "prod-app-server-01",
        "severity": "critical",
        "cvss_score": 10.0,
        "epss_score": 0.975,
        "source": "tenable",
        "plugin_id": "156327",
        "solution": "Update Apache Log4j2 to version 2.17.1 or later",
        "first_seen": (datetime.utcnow() - timedelta(days=45)).strftime("%Y-%m-%d"),
        "asset_env": "production",
        "os": "Ubuntu 20.04",
        "port": 8080,
    },
    # Duplicate of Log4Shell from Qualys — tests deduplication
    {
        "cve_id": "CVE-2021-44228",
        "title": "Log4j Remote Code Execution Vulnerability",
        "asset_ip": "10.10.5.22",
        "asset_hostname": "prod-app-server-01",
        "severity": "critical",
        "cvss_score": 9.8,
        "epss_score": 0.971,
        "source": "qualys",
        "plugin_id": "376468",
        "solution": "Upgrade Log4j to 2.17.1+",
        "first_seen": (datetime.utcnow() - timedelta(days=45)).strftime("%Y-%m-%d"),
        "asset_env": "production",
        "os": "Ubuntu 20.04",
        "port": 8080,
    },
    # --- Critical: ProxyShell Exchange ---
    {
        "cve_id": "CVE-2021-34473",
        "title": "Microsoft Exchange Server ProxyShell RCE",
        "asset_ip": "10.10.2.15",
        "asset_hostname": "mail-exchange-01",
        "severity": "critical",
        "cvss_score": 9.8,
        "epss_score": 0.968,
        "source": "rapid7",
        "plugin_id": "R7-2021-19",
        "solution": "Apply Microsoft Exchange CU July 2021 or later",
        "first_seen": (datetime.utcnow() - timedelta(days=12)).strftime("%Y-%m-%d"),
        "asset_env": "production",
        "os": "Windows Server 2019",
        "port": 443,
    },
    # --- Critical: MOVEit Transfer (CVE-2023-34362) — supply chain risk ---
    {
        "cve_id": "CVE-2023-34362",
        "title": "MOVEit Transfer SQL Injection / RCE",
        "asset_ip": "10.20.1.88",
        "asset_hostname": "moveit-transfer-prod",
        "severity": "critical",
        "cvss_score": 9.8,
        "epss_score": 0.951,
        "source": "tenable",
        "plugin_id": "176470",
        "solution": "Apply MOVEit Transfer patch released 2023-06-06",
        "first_seen": (datetime.utcnow() - timedelta(days=60)).strftime("%Y-%m-%d"),
        "asset_env": "production",
        "os": "Windows Server 2016",
        "port": 443,
    },
    # --- High: PrintNightmare ---
    {
        "cve_id": "CVE-2021-34527",
        "title": "Windows Print Spooler Remote Code Execution (PrintNightmare)",
        "asset_ip": "10.10.3.44",
        "asset_hostname": "file-print-server-02",
        "severity": "high",
        "cvss_score": 8.8,
        "epss_score": 0.820,
        "source": "qualys",
        "plugin_id": "152749",
        "solution": "Apply KB5004945 or disable Print Spooler service",
        "first_seen": (datetime.utcnow() - timedelta(days=35)).strftime("%Y-%m-%d"),
        "asset_env": "corporate",
        "os": "Windows Server 2019",
        "port": 445,
    },
    # --- High: Citrix Bleed (CVE-2023-4966) ---
    {
        "cve_id": "CVE-2023-4966",
        "title": "Citrix Bleed — NetScaler ADC Session Token Leak",
        "asset_ip": "10.30.0.5",
        "asset_hostname": "citrix-netscaler-01",
        "severity": "high",
        "cvss_score": 9.4,
        "epss_score": 0.944,
        "source": "rapid7",
        "plugin_id": "R7-2023-33",
        "solution": "Update NetScaler ADC/Gateway to patched version",
        "first_seen": (datetime.utcnow() - timedelta(days=8)).strftime("%Y-%m-%d"),
        "asset_env": "dmz",
        "os": "NetScaler ADC",
        "port": 443,
    },
    # --- High: OpenSSH regreSSHion (CVE-2024-6387) ---
    {
        "cve_id": "CVE-2024-6387",
        "title": "OpenSSH regreSSHion — Unauthenticated RCE (32-bit Linux)",
        "asset_ip": "192.168.50.14",
        "asset_hostname": "dev-linux-build-01",
        "severity": "high",
        "cvss_score": 8.1,
        "epss_score": 0.710,
        "source": "tenable",
        "plugin_id": "202340",
        "solution": "Upgrade OpenSSH to 9.8p1 or later",
        "first_seen": (datetime.utcnow() - timedelta(days=20)).strftime("%Y-%m-%d"),
        "asset_env": "development",
        "os": "Debian 11",
        "port": 22,
    },
    # --- Shadow IT: Unmanaged asset with critical vuln ---
    {
        "cve_id": "CVE-2022-47966",
        "title": "ManageEngine Multiple Products Unauthenticated RCE",
        "asset_ip": "10.99.88.77",   # This IP is NOT in known_assets in config
        "asset_hostname": "unknown-host",
        "severity": "critical",
        "cvss_score": 9.8,
        "epss_score": 0.972,
        "source": "tenable",
        "plugin_id": "169954",
        "solution": "Apply ManageEngine patch per vendor advisory",
        "first_seen": (datetime.utcnow() - timedelta(days=90)).strftime("%Y-%m-%d"),
        "asset_env": "unknown",
        "os": "Windows Server 2016",
        "port": 8080,
    },
    # --- Medium: VMware vCenter ---
    {
        "cve_id": "CVE-2021-22005",
        "title": "VMware vCenter Server Arbitrary File Upload",
        "asset_ip": "10.10.1.5",
        "asset_hostname": "vcenter-mgmt-01",
        "severity": "medium",
        "cvss_score": 6.5,
        "epss_score": 0.620,
        "source": "qualys",
        "plugin_id": "153588",
        "solution": "Apply VMware VMSA-2021-0020 patch",
        "first_seen": (datetime.utcnow() - timedelta(days=5)).strftime("%Y-%m-%d"),
        "asset_env": "infrastructure",
        "os": "VMware vCenter 6.7",
        "port": 443,
    },
    # --- Medium: Spring4Shell ---
    {
        "cve_id": "CVE-2022-22965",
        "title": "Spring Framework RCE (Spring4Shell)",
        "asset_ip": "10.10.5.30",
        "asset_hostname": "prod-api-gateway-02",
        "severity": "medium",
        "cvss_score": 5.7,
        "epss_score": 0.542,
        "source": "rapid7",
        "plugin_id": "R7-2022-07",
        "solution": "Upgrade Spring Framework to 5.3.18+ or 5.2.20+",
        "first_seen": (datetime.utcnow() - timedelta(days=15)).strftime("%Y-%m-%d"),
        "asset_env": "production",
        "os": "Ubuntu 22.04",
        "port": 8443,
    },
]


class MockConnector:
    """Returns realistic mock vulnerability data for demo/testing."""

    def fetch(self) -> list:
        return [v.copy() for v in MOCK_VULNS]
