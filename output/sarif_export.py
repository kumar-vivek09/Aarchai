"""Export findings in SARIF 2.1.0 format for GitHub/GitLab/DefectDojo."""
from __future__ import annotations
import json
from pathlib import Path

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "none",
}


def export_sarif(findings: list, scan_id: int, target, out_dir: Path) -> Path:
    """Write findings.sarif (SARIF v2.1.0) to out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity or "info")
        tool = getattr(f, "tool", "aarchai") or "aarchai"
        ftype = getattr(f, "finding_type", "finding") or "finding"
        rule_id = f"{tool}/{ftype}"

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": ftype,
                "shortDescription": {"text": getattr(f, "title", ftype) or ftype},
                "help": {"text": getattr(f, "remediation", "") or "Review and remediate finding."},
            }

        uri = getattr(f, "url", None) or getattr(f, "host", None) or getattr(target, "value", "target")
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {
                "text": f"{getattr(f, 'title', '')}: {(getattr(f, 'description', '') or '')[:500]}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(uri)}
                    }
                }
            ],
            "properties": {
                "severity": sev,
                "scan_id": scan_id,
                "cve_ids": getattr(f, "cve_ids", None) or [],
                "cvss_score": getattr(f, "cvss_score", None),
                "correlated_confidence": getattr(f, "correlated_confidence", None),
                "fingerprint_hash": getattr(f, "fingerprint_hash", None),
            },
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Aarchai",
                        "version": "2.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    sarif_path = out_dir / "findings.sarif"
    sarif_path.write_text(json.dumps(sarif, indent=2, default=str), encoding="utf-8")
    return sarif_path
