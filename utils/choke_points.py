"""Choke-point remediation optimizer over the NetworkX attack graph."""
from __future__ import annotations
import json
from pathlib import Path
import networkx as nx
from utils.criticality import compute_business_risk


def build_remediation_graph(findings: list, assets: list, target_label: str = "target") -> nx.DiGraph:
    """Build a directed attack-surface graph linking entry -> assets -> findings -> impact."""
    G = nx.DiGraph()
    G.add_node("attacker", type="attacker", label="Internet")
    G.add_node("impact_crown", type="impact", label=f"Crown Jewel ({target_label})")

    active_findings = [f for f in findings if not getattr(f, "is_suppressed", False)]

    asset_nodes = {}
    for a in assets:
        aid = f"asset_{getattr(a, 'id', id(a))}"
        val = str(getattr(a, "value", "") or "")
        G.add_node(aid, type="asset", asset_type=getattr(a, "asset_type", ""), value=val)
        G.add_edge("attacker", aid, relation="exposes")
        if val:
            asset_nodes.setdefault(val.lower(), []).append(aid)

    for f in active_findings:
        fid = f"vuln_{getattr(f, 'id', id(f))}"
        risk = compute_business_risk(f, assets)
        G.add_node(
            fid,
            type="vulnerability",
            finding_id=getattr(f, "id", None),
            title=getattr(f, "title", ""),
            severity=f.severity.value if hasattr(f.severity, "value") else str(getattr(f, "severity", "info")),
            risk_score=risk["business_risk_score"],
            criticality=risk["criticality"],
        )

        host = (getattr(f, "host", None) or "").lower()
        url = (getattr(f, "url", None) or "").lower()
        matched_assets = []
        for val, aids in asset_nodes.items():
            if val == host or (url and val in url) or (host and host in val):
                matched_assets.extend(aids)

        if matched_assets:
            for aid in set(matched_assets):
                G.add_edge(aid, fid, relation="has_vulnerability")
        else:
            G.add_edge("attacker", fid, relation="direct_exposure")

        G.add_edge(fid, "impact_crown", relation="enables_compromise")

    return G


def compute_choke_points(
    findings: list,
    assets: list,
    target_label: str = "target",
    top_n: int = 5,
    out_dir: Path | str | None = None,
) -> dict:
    """Compute top N findings whose remediation breaks the most weighted attack paths."""
    active_findings = [f for f in findings if not getattr(f, "is_suppressed", False)]
    if not active_findings:
        result = {"total_paths": 0, "choke_points": [], "summary": "No active findings to optimize."}
        if out_dir:
            (Path(out_dir) / "choke_points.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    G = build_remediation_graph(active_findings, assets, target_label=target_label)

    # Enumerate all simple paths from attacker -> impact_crown
    all_paths = list(nx.all_simple_paths(G, source="attacker", target="impact_crown", cutoff=5))
    total_paths = len(all_paths)

    # Map each vuln node to the set of path indices it participates in
    vuln_paths: dict[str, set[int]] = {}
    for idx, path in enumerate(all_paths):
        for node in path:
            if str(node).startswith("vuln_"):
                vuln_paths.setdefault(node, set()).add(idx)

    # Greedy set cover weighted by risk_score to maximize path reduction
    remaining_paths = set(range(total_paths))
    selected = []
    used_nodes = set()

    for _ in range(min(top_n, len(vuln_paths))):
        best_node = None
        best_score = -1.0
        best_covered = set()

        for node, p_indices in vuln_paths.items():
            if node in used_nodes:
                continue
            newly_covered = p_indices & remaining_paths
            if not newly_covered:
                continue
            risk_w = G.nodes[node].get("risk_score", 10) / 100.0
            candidate_score = len(newly_covered) * (1.0 + risk_w)
            if candidate_score > best_score:
                best_score = candidate_score
                best_node = node
                best_covered = newly_covered

        if not best_node:
            break

        used_nodes.add(best_node)
        remaining_paths -= best_covered
        node_data = G.nodes[best_node]
        broken_total = total_paths - len(remaining_paths)
        selected.append({
            "finding_id": node_data.get("finding_id"),
            "title": node_data.get("title"),
            "severity": node_data.get("severity"),
            "criticality": node_data.get("criticality"),
            "business_risk_score": node_data.get("risk_score"),
            "paths_broken": len(best_covered),
            "cumulative_paths_broken": broken_total,
            "cumulative_reduction_pct": round((broken_total / total_paths) * 100, 1) if total_paths else 0.0,
        })

    top_pct = selected[-1]["cumulative_reduction_pct"] if selected else 0.0
    result = {
        "total_paths": total_paths,
        "choke_points": selected,
        "summary": f"Fixing top {len(selected)} finding(s) eliminates {top_pct}% of {total_paths} reachable attack path(s).",
    }

    if out_dir:
        (Path(out_dir) / "choke_points.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
