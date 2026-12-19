"""Attack surface & shadow API drift detection across scans."""
from __future__ import annotations
import json
from pathlib import Path


def compute_surface_drift(session, scan_id: int, out_dir: Path | str | None = None) -> dict:
    """Compare assets, open ports, APIs, and tech stacks against the previous scan."""
    from core.db import Asset
    from diff_engine.snapshot import get_previous_scan_id

    prev_id = get_previous_scan_id(session, scan_id)
    if not prev_id:
        res = {
            "scan_id": scan_id,
            "prev_scan_id": None,
            "has_drift": False,
            "new_subdomains": [],
            "removed_subdomains": [],
            "new_open_ports": [],
            "closed_ports": [],
            "new_urls_or_apis": [],
            "tech_stack_changes": [],
        }
        if out_dir:
            (Path(out_dir) / "surface_drift.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        return res

    curr_assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
    prev_assets = session.query(Asset).filter(Asset.scan_id == prev_id).all()

    def _by_type(rows, atype):
        return {str(a.value) for a in rows if a.asset_type == atype and a.value}

    def _ports(rows):
        return {f"{a.value}:{a.port}/{a.protocol or 'tcp'}" for a in rows if a.asset_type == "port" and a.port}

    def _tech_map(rows):
        m: dict[str, set[str]] = {}
        for a in rows:
            if a.value and a.tech_stack:
                m.setdefault(str(a.value), set()).update(str(t) for t in a.tech_stack)
        return m

    curr_subs = _by_type(curr_assets, "subdomain")
    prev_subs = _by_type(prev_assets, "subdomain")

    curr_ports = _ports(curr_assets)
    prev_ports = _ports(prev_assets)

    curr_urls = _by_type(curr_assets, "url")
    prev_urls = _by_type(prev_assets, "url")

    curr_tech = _tech_map(curr_assets)
    prev_tech = _tech_map(prev_assets)
    tech_changes = []
    for url, techs in sorted(curr_tech.items()):
        added = sorted(techs - prev_tech.get(url, set()))
        removed = sorted(prev_tech.get(url, set()) - techs)
        if added or removed:
            tech_changes.append({"asset": url, "added": added, "removed": removed})

    new_subs = sorted(curr_subs - prev_subs)
    rem_subs = sorted(prev_subs - curr_subs)
    new_ports = sorted(curr_ports - prev_ports)
    closed_ports = sorted(prev_ports - curr_ports)
    new_urls = sorted(curr_urls - prev_urls)

    has_drift = bool(new_subs or rem_subs or new_ports or closed_ports or new_urls or tech_changes)
    res = {
        "scan_id": scan_id,
        "prev_scan_id": prev_id,
        "has_drift": has_drift,
        "new_subdomains": new_subs,
        "removed_subdomains": rem_subs,
        "new_open_ports": new_ports,
        "closed_ports": closed_ports,
        "new_urls_or_apis": new_urls,
        "tech_stack_changes": tech_changes,
    }

    if out_dir:
        (Path(out_dir) / "surface_drift.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    return res
