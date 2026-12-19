"""Policy-as-Code & Security SLA evaluation engine."""
from __future__ import annotations
from datetime import datetime, timedelta
import json
from pathlib import Path
from utils.criticality import compute_business_risk

DEFAULT_POLICY = {
    "name": "default-security-sla",
    "block_kev_on_crown_jewel": True,
    "max_critical": 0,
    "max_high": None,
    "sla_days": {
        "critical": 7,
        "high": 30,
        "medium": 90,
    },
}


def load_policy(path: str | None) -> dict:
    if not path:
        return dict(DEFAULT_POLICY)
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    merged = dict(DEFAULT_POLICY)
    merged.update(data)
    return merged


def evaluate_policy(findings: list, assets: list, policy: dict | None = None, now: datetime | None = None) -> dict:
    """Evaluate active findings against policy rules and SLA thresholds."""
    pol = policy or DEFAULT_POLICY
    now = now or datetime.utcnow()
    active = [f for f in findings if not getattr(f, "is_suppressed", False)]

    violations: list[dict] = []
    warnings: list[dict] = []

    crit_count = sum(1 for f in active if (getattr(f, "severity", "") or "").lower() == "critical")
    high_count = sum(1 for f in active if (getattr(f, "severity", "") or "").lower() == "high")

    max_crit = pol.get("max_critical")
    if max_crit is not None and crit_count > max_crit:
        violations.append({
            "rule": "max_critical",
            "message": f"Found {crit_count} active critical finding(s) (max allowed: {max_crit})",
        })

    max_high = pol.get("max_high")
    if max_high is not None and high_count > max_high:
        violations.append({
            "rule": "max_high",
            "message": f"Found {high_count} active high finding(s) (max allowed: {max_high})",
        })

    sla_days = pol.get("sla_days") or {}
    for f in active:
        sev = (getattr(f, "severity", "") or "info").lower()
        risk = compute_business_risk(f, assets)

        if pol.get("block_kev_on_crown_jewel") and getattr(f, "in_cisa_kev", False) and risk["criticality"] == "crown_jewel":
            violations.append({
                "rule": "block_kev_on_crown_jewel",
                "finding_id": getattr(f, "id", None),
                "message": f"CISA KEV finding #{getattr(f, 'id', '?')} ({getattr(f, 'title', '')}) on crown_jewel asset",
            })

        limit = sla_days.get(sev)
        created = getattr(f, "created_at", None)
        if limit is not None and created is not None:
            age_days = (now - created).days
            if age_days > limit:
                warnings.append({
                    "rule": "sla_breach",
                    "finding_id": getattr(f, "id", None),
                    "message": f"SLA breach ({sev} > {limit}d, age {age_days}d): {getattr(f, 'title', '')}",
                })

    return {
        "policy": pol.get("name", "custom"),
        "passed": len(violations) == 0,
        "violations": violations,
        "warnings": warnings,
        "checked_findings": len(active),
    }
