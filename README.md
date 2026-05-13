# 🛡️ vuln-report-automator

> Multi-source vulnerability ingestion, intelligent risk scoring, and automated reporting — built to solve the real noise problem in enterprise VM programs.

---

## The Problem This Solves

Enterprise vulnerability management programs are drowning in data, not intelligence.

**Common pain points this tool directly addresses:**

| Problem | How This Tool Tackles It |
|---|---|
| Running Tenable + Qualys + Rapid7 produces 3x duplicate findings | Cross-scanner CVE deduplication merges findings into single enriched records |
| CVSS scores alone are useless for prioritization | Composite risk score: CVSS × EPSS × Asset Criticality |
| SLA breaches are discovered after the fact | Proactive SLA countdown tagging: `BREACHED`, `CRITICAL_RISK`, `AT_RISK`, `ON_TRACK` |
| Rogue/unmanaged assets are invisible until it's too late | Shadow IT detection flags findings on assets not in managed inventory |
| Analysts waste time manually formatting reports | Auto-generates professional HTML + CSV reports, ready for leadership or SIEM ingestion |

---

## Features

- **Multi-scanner ingestion** — Tenable.io, Qualys VMDR, Rapid7 InsightVM (+ mock mode for testing)
- **CVE deduplication** — Same CVE on same host seen by 3 scanners = 1 enriched record with all source metadata preserved
- **Composite risk scoring** — `CVSS × (1 + EPSS) × Asset Criticality Multiplier`, normalized 0–100
- **Risk tiering** — TIER-1 IMMEDIATE / TIER-2 URGENT / TIER-3 SCHEDULED / TIER-4 BACKLOG
- **SLA breach prediction** — Per-finding countdown based on configurable SLA policy (Critical=7d, High=30d, etc.)
- **Shadow IT flagging** — Cross-references findings against known asset inventory
- **HTML report** — Dark-themed executive dashboard with metrics, badges, and risk indicators
- **CSV export** — Clean structured output for Power BI, ServiceNow, or SIEM ingestion
- **ServiceNow auto-ticketing** — Creates incidents for Critical + SLA-breached findings (optional)

---

## Quick Start

```bash
git clone https://github.com/your-handle/vuln-report-automator.git
cd vuln-report-automator
pip install -r requirements.txt

# Run with built-in mock data (no API keys needed)
python3 vuln_automator.py --dry-run --output both
```

Reports will be generated in `output/`.

---

## Configuration

Copy and populate `config/config.json` with your API credentials:

```json
{
  "tenable": {
    "access_key": "YOUR_KEY",
    "secret_key": "YOUR_SECRET"
  },
  "qualys": {
    "username": "...",
    "password": "..."
  },
  "rapid7": {
    "api_key": "..."
  },
  "sla_policy": {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180
  },
  "asset_criticality": {
    "production": 2.0,
    "dmz": 1.8,
    "infrastructure": 1.5,
    "corporate": 1.2,
    "development": 0.8,
    "unknown": 1.5
  },
  "known_assets": ["10.10.5.22", "10.10.2.15"]
}
```

---

## CLI Options

```
python3 vuln_automator.py [OPTIONS]

  --config PATH        Path to config file (default: config/config.json)
  --output FORMAT      html | csv | both (default: both)
  --min-cvss FLOAT     Minimum CVSS score to include (default: 4.0)
  --source SOURCE      tenable | qualys | rapid7 | all (default: all)
  --dry-run            Use mock data, no live API calls
```

---

## Risk Scoring Model

```
Composite Score = CVSS × (1 + EPSS) × Asset Criticality Multiplier
Normalized to 0–100
```

**Why EPSS?**
CVSS measures *severity* — it tells you how bad exploitation could be. EPSS (Exploit Prediction Scoring System) measures *likelihood* — it tells you how probable exploitation is within 30 days. Combining both gives a much sharper signal for prioritization.

**Asset Criticality Multipliers:**
- `production` → 2.0x
- `dmz` → 1.8x
- `infrastructure` → 1.5x
- `corporate` → 1.2x
- `development` → 0.8x
- `unknown` → 1.5x *(treat unidentified assets as high risk)*

---

## Report Sample

The HTML report includes:
- Executive summary metric cards (total findings, critical count, SLA breached, shadow IT)
- Full prioritized findings table with CVE, asset, severity, CVSS, EPSS, composite risk score, SLA status, and scanner source attribution
- Color-coded risk tiers and SLA status indicators

---

## Roadmap

- [ ] Live Tenable.io / Qualys / Rapid7 API connectors
- [ ] Jira ticket auto-creation
- [ ] CrowdStrike Spotlight integration (runtime vuln context)
- [ ] Microsoft Sentinel alert forwarding via Logic App
- [ ] Power BI `.pbix` template for executive dashboards
- [ ] CVSS v4.0 scoring support
- [ ] CISA KEV (Known Exploited Vulnerabilities) cross-reference

---

## Author

**Nelson Luwoye** — IT Security & Vulnerability Management Professional  
8+ years in enterprise security across Canadian financial institutions.  
Stack: Tenable · Qualys · Rapid7 · CrowdStrike · Sentinel · Splunk · Entra ID · ServiceNow · PowerShell

---

## License

MIT License — free to use, fork, and extend.
