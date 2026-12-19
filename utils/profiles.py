"""Scan intensity profiles and automated retention pruning."""
from __future__ import annotations
from datetime import datetime, timedelta
from pathlib import Path
import shutil

SCAN_PROFILES = {
    "stealth": {
        "description": "Low-noise passive + fingerprinting + intel/correlation",
        "fast": True,
        "no_passive": False,
        "default_stages": "0,1,3b,5,14,6",
        "tool_timeout": 120,
    },
    "standard": {
        "description": "Balanced full recon pipeline",
        "fast": False,
        "no_passive": False,
        "default_stages": "all",
        "tool_timeout": 300,
    },
    "aggressive": {
        "description": "Extended timeouts and deep active/advanced coverage",
        "fast": False,
        "no_passive": False,
        "default_stages": "all",
        "tool_timeout": 600,
    },
}


def get_profile(name: str | None) -> dict:
    key = (name or "standard").lower()
    if key not in SCAN_PROFILES:
        raise ValueError(f"Unknown scan profile: {name}. Choose from: {', '.join(SCAN_PROFILES)}")
    return dict(SCAN_PROFILES[key])


def prune_old_scans(session, older_than_days: int = 30, output_dir: str = "./reports", dry_run: bool = False) -> dict:
    """Delete scans older than `older_than_days` from DB and disk."""
    from core.db import Scan, AttackPath

    cutoff = datetime.utcnow() - timedelta(days=older_than_days)
    old_scans = session.query(Scan).filter(Scan.created_at < cutoff).all()
    pruned_ids = [s.id for s in old_scans]

    if not dry_run and pruned_ids:
        session.query(AttackPath).filter(AttackPath.scan_id.in_(pruned_ids)).delete(synchronize_session=False)
        for sc in old_scans:
            session.delete(sc)
            report_dir = Path(output_dir) / f"scan_{sc.id}"
            if report_dir.exists():
                shutil.rmtree(report_dir, ignore_errors=True)
        session.commit()

    return {
        "dry_run": dry_run,
        "older_than_days": older_than_days,
        "pruned_count": len(pruned_ids),
        "pruned_scan_ids": pruned_ids,
    }
