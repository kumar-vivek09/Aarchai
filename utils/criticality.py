"""Business criticality classification and crown-jewel risk scoring."""
from __future__ import annotations

CRITICALITY_WEIGHTS = {
    "crown_jewel": 1.5,
    "production":  1.2,
    "staging":     0.9,
    "dev":         0.6,
}

_CROWN_JEWEL_HINTS = (
    "pay", "billing", "checkout", "auth", "login", "sso", "oauth",
    "admin", "vault", "secret", "kms", "dc0", "ad.", "prod-db", "api.",
)
_STAGING_HINTS = ("staging", "stage", "uat", "preprod", "qa")
_DEV_HINTS = ("dev", "test", "sandbox", "demo", "local")

_SEV_BASE = {
    "critical": 90,
    "high": 70,
    "medium": 45,
    "low": 20,
    "info": 5,
    "unknown": 10,
}


def infer_asset_criticality(value: str, asset_type: str = "") -> str:
    """Infer business criticality tier from asset hostname/value and type."""
    v = (value or "").lower()
    if asset_type in ("k8s_api", "container_registry", "ad_user", "smb_share"):
        return "crown_jewel"
    if any(h in v for h in _DEV_HINTS):
        return "dev"
    if any(h in v for h in _STAGING_HINTS):
        return "staging"
    if any(h in v for h in _CROWN_JEWEL_HINTS):
        return "crown_jewel"
    return "production"


def compute_business_risk(finding, assets: list | None = None) -> dict:
    """Compute business risk score (0-100) factoring asset criticality, KEV, and confidence."""
    sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity or "info")
    base = _SEV_BASE.get(sev.lower(), 10)

    criticality = "production"
    if assets:
        host = (getattr(finding, "host", None) or "").lower()
        url = (getattr(finding, "url", None) or "").lower()
        matched_tiers = []
        for a in assets:
            val = (getattr(a, "value", None) or "").lower()
            if val and (val == host or val in url or host in val):
                tier = getattr(a, "criticality", None) or infer_asset_criticality(val, getattr(a, "asset_type", ""))
                matched_tiers.append(tier)
        if matched_tiers:
            criticality = max(matched_tiers, key=lambda t: CRITICALITY_WEIGHTS.get(t, 1.0))
    elif getattr(finding, "host", None):
        criticality = infer_asset_criticality(finding.host)

    weight = CRITICALITY_WEIGHTS.get(criticality, 1.0)
    conf = getattr(finding, "correlated_confidence", None) or getattr(finding, "confidence_score", 50) or 50
    kev_bonus = 15 if getattr(finding, "in_cisa_kev", False) else 0
    exploit_bonus = 8 if getattr(finding, "exploit_available", False) else 0

    raw_score = (base * weight) * (0.6 + 0.4 * (conf / 100.0)) + kev_bonus + exploit_bonus
    score = int(max(0, min(100, round(raw_score))))
    return {
        "business_risk_score": score,
        "criticality": criticality,
        "weight": weight,
    }
