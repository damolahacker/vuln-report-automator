"""
risk_engine.py
--------------
Composite risk scoring: CVSS x EPSS x Asset Criticality

Why this matters:
  CVSS alone is a terrible prioritization tool. A CVSS 9.8 on a dev sandbox
  is far less urgent than a CVSS 7.5 on a production payment system with a
  high EPSS score (probability of exploitation in the wild within 30 days).

  This engine combines three dimensions:
    1. CVSS base score (0-10)
    2. EPSS score (0-1, probability of exploitation)
    3. Asset criticality multiplier (defined in config)

  Formula: composite = cvss * (1 + epss) * criticality_multiplier
  Result is normalized to 0-100 for reporting clarity.
"""


DEFAULT_CRITICALITY = {
    "production": 2.0,
    "dmz": 1.8,
    "infrastructure": 1.5,
    "corporate": 1.2,
    "development": 0.8,
    "unknown": 1.5,   # Unknown env = treat as high risk (shadow IT logic)
}


class RiskEngine:
    def __init__(self, custom_criticality: dict = None):
        self.criticality = {**DEFAULT_CRITICALITY, **(custom_criticality or {})}

    def score(self, vulns: list) -> list:
        max_raw = 0
        raw_scores = []

        for v in vulns:
            cvss = float(v.get("cvss_score", 5.0))
            epss = float(v.get("epss_score", 0.1))
            env = v.get("asset_env", "unknown").lower()
            multiplier = self.criticality.get(env, 1.0)
            raw = cvss * (1 + epss) * multiplier
            raw_scores.append(raw)
            if raw > max_raw:
                max_raw = raw

        for i, v in enumerate(vulns):
            normalized = round((raw_scores[i] / max_raw) * 100, 1) if max_raw > 0 else 0
            v["composite_risk_score"] = normalized
            v["risk_tier"] = self._tier(normalized)

        return vulns

    def _tier(self, score: float) -> str:
        if score >= 85:
            return "TIER-1 IMMEDIATE"
        elif score >= 65:
            return "TIER-2 URGENT"
        elif score >= 40:
            return "TIER-3 SCHEDULED"
        else:
            return "TIER-4 BACKLOG"
