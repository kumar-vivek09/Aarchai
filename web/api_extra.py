"""Extra API routes: triage, attack graph, diff, attack paths, correlation, doctor, tickets."""
import json
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from web.auth import require_role, verify_token, issue_token

router = APIRouter()

VALID_TRIAGE_STATUSES = {"confirmed", "false_positive", "accepted_risk"}


class TriageRequest(BaseModel):
    status: str   # confirmed | false_positive | accepted_risk


@router.post("/api/scan/{scan_id}/findings/{finding_id}/triage")
async def triage_finding(scan_id: int, finding_id: int, req: TriageRequest, _role: str = Depends(require_role("analyst"))):
    if req.status not in VALID_TRIAGE_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid triage status: {req.status}")
    from core.db import get_session, Finding
    session = get_session()
    try:
        f = session.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        f.triage_status = req.status
        if req.status == "false_positive":
            f.is_suppressed = True
        session.commit()
        return {"ok": True, "finding_id": finding_id, "status": req.status}
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/graph")
async def get_attack_graph(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return nodes + edges for D3.js force-directed attack graph."""
    from core.db import get_session, Finding, Asset
    session = get_session()

    findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
    assets   = session.query(Asset).filter(Asset.scan_id == scan_id).all()

    nodes, edges, node_ids = [], [], set()

    def add_node(nid, label, ntype, severity="info", extra=None):
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append({"id": nid, "label": label, "type": ntype,
                          "severity": severity, **(extra or {})})

    def add_edge(src, tgt, label=""):
        edges.append({"source": src, "target": tgt, "label": label})

    # Target node
    from core.db import Scan, Target
    scan = session.get(Scan, scan_id)
    tgt  = session.get(Target, scan.target_id) if scan else None
    root_id = f"target_{scan_id}"
    add_node(root_id, tgt.input if tgt else "target", "target", "info")

    # Subdomain and IP nodes (index by value so ports attach to their host)
    host_nodes: dict[str, str] = {}
    for a in assets:
        if a.asset_type == "subdomain":
            nid = f"sub_{a.id}"
            add_node(nid, a.value[:40], "subdomain", "info")
            add_edge(root_id, nid, "subdomain of")
            if a.value:
                host_nodes.setdefault(a.value, nid)
        elif a.asset_type == "ip":
            nid = f"ip_{a.id}"
            add_node(nid, a.value, "ip", "info")
            add_edge(root_id, nid, "resolves to")
            if a.value:
                host_nodes.setdefault(a.value, nid)

    for a in assets:
        if a.asset_type == "port":
            nid = f"port_{a.id}"
            label = f"{a.value}:{a.port}/{a.protocol or 'tcp'}"
            add_node(nid, label, "port", "info", {"service": a.service or ""})
            parent = host_nodes.get(a.value, root_id)
            add_edge(parent, nid, "open port")

    # Finding nodes — link to host
    for f in findings:
        if f.is_suppressed:
            continue
        nid = f"finding_{f.id}"
        sev = f.severity
        add_node(nid, f.title[:50], "finding", sev, {
            "tool": f.tool,
            "cve":  (f.cve_ids or [])[:1],
            "exploit": f.exploit_available,
            "kev":     f.in_cisa_kev,
        })
        # Link finding to its host node
        host_nid = None
        for a in assets:
            if a.asset_type in ("ip","subdomain") and a.value == f.host:
                host_nid = f"{'ip' if a.asset_type=='ip' else 'sub'}_{a.id}"
                break
        add_edge(host_nid or root_id, nid, f.finding_type or "finding")

        # Link CVEs
        for cve in (f.cve_ids or []):
            cve_nid = f"cve_{cve}"
            add_node(cve_nid, cve, "cve", "high" if (f.cvss_score or 0) >= 7 else "medium",
                     {"cvss": f.cvss_score, "exploit": f.exploit_available, "kev": f.in_cisa_kev})
            add_edge(nid, cve_nid, "CVE")

            # Link exploit if available
            if f.exploit_links:
                ex_nid = f"exploit_{cve}"
                add_node(ex_nid, f"Exploit for {cve}", "exploit", "critical")
                add_edge(cve_nid, ex_nid, "PoC/exploit")

    session.close()
    return {"nodes": nodes, "edges": edges, "stats": {
        "nodes": len(nodes), "edges": len(edges)
    }}


@router.get("/api/scan/{scan_id}/attacker")
async def get_attacker_analysis(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return the AI attacker perspective report."""
    from config import OUTPUT_DIR
    p = Path(OUTPUT_DIR) / f"scan_{scan_id}" / "attacker_perspective.txt"
    if p.exists():
        return {"text": p.read_text(encoding="utf-8")}
    return {"text": "Attacker analysis not yet generated. Run with stage 7 enabled."}


@router.get("/api/scan/{scan_id}/diff")
async def get_scan_diff(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return structured delta between this scan and the previous scan on the same target."""
    from core.db import get_session
    from diff_engine.diff import compute_diff_for_scan
    session = get_session()
    try:
        diff = compute_diff_for_scan(session, scan_id)
        if not diff:
            return {"scan_id": scan_id, "prev_scan_id": None, "new": [], "resolved": [], "unchanged_count": 0}
        return {"scan_id": scan_id, **diff}
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/attack-paths")
async def get_attack_paths(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return correlated AttackPath records from the database."""
    from core.db import get_session, AttackPath
    session = get_session()
    try:
        rows = session.query(AttackPath).filter(AttackPath.scan_id == scan_id).all()
        return [
            {
                "id": r.id,
                "path_id": r.path_id,
                "entry_node": r.entry_node,
                "target_node": r.target_node,
                "likelihood": r.likelihood,
                "severity": r.severity,
                "techniques": r.techniques or [],
                "chain_json": r.chain_json or {},
                "created_at": str(r.created_at or ""),
            }
            for r in rows
        ]
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/correlation")
async def get_correlation_data(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return Stage 14 correlation graph and correlated findings."""
    from config import OUTPUT_DIR
    from core.db import get_session, Finding
    graph_path = Path(OUTPUT_DIR) / f"scan_{scan_id}" / "correlation_graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8")) if graph_path.exists() else None
    session = get_session()
    try:
        findings = (
            session.query(Finding)
            .filter(Finding.scan_id == scan_id, Finding.is_suppressed == False)
            .all()
        )
        return {
            "scan_id": scan_id,
            "graph": graph,
            "correlated_findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "confidence_score": f.confidence_score,
                    "correlated_confidence": f.correlated_confidence,
                    "cve_ids": f.cve_ids or [],
                    "in_cisa_kev": f.in_cisa_kev,
                }
                for f in findings
            ],
        }
    finally:
        session.close()


@router.get("/api/doctor")
async def api_doctor(_role: str = Depends(require_role("viewer"))):
    """Return environment healthcheck."""
    from core.doctor import run_doctor
    return run_doctor()


class TokenRequest(BaseModel):
    api_key: str


@router.post("/api/auth/token")
async def exchange_token(req: TokenRequest):
    """Exchange a configured static API key for a signed bearer token."""
    role = verify_token(req.api_key)
    if not role:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return {"access_token": issue_token(role), "token_type": "bearer", "role": role}


class TicketRequest(BaseModel):
    provider: str = "preview"  # preview | jira | github


@router.post("/api/scan/{scan_id}/findings/{finding_id}/ticket")
async def create_ticket(scan_id: int, finding_id: int, req: TicketRequest, _role: str = Depends(require_role("analyst"))):
    """Create or preview a Jira/GitHub issue for a finding."""
    import requests
    import config
    from core.db import get_session, Finding

    session = get_session()
    try:
        f = session.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")

        summary = f"[{f.severity.upper()}] {f.title}"
        body = (
            f"Scan #{scan_id} | Tool: {f.tool}\n"
            f"Host: {f.host or ''} | URL: {f.url or ''}\n"
            f"CVEs: {', '.join(f.cve_ids or [])}\n\n"
            f"{(f.description or '')[:1500]}\n\n"
            f"Remediation:\n{f.remediation or 'Review and remediate.'}"
        )

        if req.provider == "preview":
            return {"provider": "preview", "title": summary, "body": body}

        if req.provider == "github":
            if not (config.GITHUB_TOKEN and config.GITHUB_REPO):
                raise HTTPException(status_code=400, detail="GITHUB_TOKEN and GITHUB_REPO must be configured")
            resp = requests.post(
                f"https://api.github.com/repos/{config.GITHUB_REPO}/issues",
                headers={"Authorization": f"Bearer {config.GITHUB_TOKEN}", "Accept": "application/vnd.github+json"},
                json={"title": summary, "body": body},
                timeout=15,
            )
            resp.raise_for_status()
            data = resp.json()
            return {"provider": "github", "url": data.get("html_url"), "number": data.get("number")}

        if req.provider == "jira":
            if not (config.JIRA_URL and config.JIRA_USER and config.JIRA_TOKEN and config.JIRA_PROJECT):
                raise HTTPException(status_code=400, detail="JIRA_URL, JIRA_USER, JIRA_TOKEN, JIRA_PROJECT must be configured")
            resp = requests.post(
                f"{config.JIRA_URL.rstrip('/')}/rest/api/2/issue",
                auth=(config.JIRA_USER, config.JIRA_TOKEN),
                json={
                    "fields": {
                        "project": {"key": config.JIRA_PROJECT},
                        "summary": summary[:250],
                        "description": body,
                        "issuetype": {"name": "Bug"},
                    }
                },
                timeout=15,
            )
            resp.raise_for_status()
            data = resp.json()
            return {"provider": "jira", "key": data.get("key")}

        raise HTTPException(status_code=400, detail=f"Unsupported ticket provider: {req.provider}")
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/choke-points")
async def get_choke_points(scan_id: int, top_n: int = 5, _role: str = Depends(require_role("viewer"))):
    """Return mathematically optimal choke-point remediation plan."""
    from core.db import get_session, Finding, Asset, Scan, Target
    from utils.choke_points import compute_choke_points
    session = get_session()
    try:
        sc = session.get(Scan, scan_id)
        tgt = session.get(Target, sc.target_id) if sc else None
        findings = session.query(Finding).filter(Finding.scan_id == scan_id, Finding.is_suppressed == False).all()
        assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
        return compute_choke_points(findings, assets, target_label=tgt.input if tgt else "target", top_n=top_n)
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/drift")
async def get_surface_drift(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return attack surface & shadow API drift vs previous scan."""
    from core.db import get_session
    from diff_engine.drift import compute_surface_drift
    session = get_session()
    try:
        return compute_surface_drift(session, scan_id)
    finally:
        session.close()


@router.post("/api/scan/{scan_id}/findings/{finding_id}/reverify")
async def api_reverify_finding(scan_id: int, finding_id: int, _role: str = Depends(require_role("analyst"))):
    """Replay benign PoC check on a single finding to verify if a fix worked."""
    from core.db import get_session, Finding
    from utils.verifier import reverify_finding
    session = get_session()
    try:
        f = session.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        return reverify_finding(f, session=session)
    finally:
        session.close()


class CriticalityRequest(BaseModel):
    criticality: str  # crown_jewel | production | staging | dev


@router.post("/api/scan/{scan_id}/assets/{asset_id}/criticality")
async def set_asset_criticality(scan_id: int, asset_id: int, req: CriticalityRequest, _role: str = Depends(require_role("analyst"))):
    """Update business criticality tier for an asset."""
    from utils.criticality import CRITICALITY_WEIGHTS
    if req.criticality not in CRITICALITY_WEIGHTS:
        raise HTTPException(status_code=400, detail=f"Invalid criticality: {req.criticality}")
    from core.db import get_session, Asset
    session = get_session()
    try:
        a = session.query(Asset).filter(Asset.id == asset_id, Asset.scan_id == scan_id).first()
        if not a:
            raise HTTPException(status_code=404, detail="Asset not found")
        a.criticality = req.criticality
        session.commit()
        return {"ok": True, "asset_id": asset_id, "criticality": req.criticality}
    finally:
        session.close()


class AskRequest(BaseModel):
    question: str


@router.post("/api/scan/{scan_id}/ask")
async def api_ask_copilot(scan_id: int, req: AskRequest, _role: str = Depends(require_role("viewer"))):
    """Natural-language security copilot query over the scan DB and attack graph."""
    from core.db import get_session
    from utils.copilot import ask_scan_copilot
    session = get_session()
    try:
        res = ask_scan_copilot(scan_id, req.question, session)
        if "error" in res:
            raise HTTPException(status_code=404, detail=res["error"])
        return res
    finally:
        session.close()


class OrgCreateRequest(BaseModel):
    name: str
    description: Optional[str] = None


@router.get("/api/orgs")
async def list_orgs(_role: str = Depends(require_role("viewer"))):
    """List all organizations / workspaces."""
    from core.db import get_session, Organization
    session = get_session()
    try:
        orgs = session.query(Organization).order_by(Organization.id.desc()).all()
        return [
            {
                "id": o.id,
                "name": o.name,
                "description": o.description or "",
                "target_count": len(o.targets),
                "created_at": str(o.created_at or ""),
            }
            for o in orgs
        ]
    finally:
        session.close()


@router.post("/api/orgs")
async def create_org(req: OrgCreateRequest, _role: str = Depends(require_role("analyst"))):
    """Create a new organization / workspace."""
    from core.db import get_session, Organization
    session = get_session()
    try:
        existing = session.query(Organization).filter_by(name=req.name).first()
        if existing:
            return {"id": existing.id, "name": existing.name}
        org = Organization(name=req.name, description=req.description)
        session.add(org)
        session.commit()
        return {"id": org.id, "name": org.name}
    finally:
        session.close()


@router.get("/api/orgs/{org_id}/summary")
async def org_summary(org_id: int, _role: str = Depends(require_role("viewer"))):
    """Aggregated findings and posture summary across all targets in an organization."""
    from core.db import get_session, Organization, Scan, Finding
    session = get_session()
    try:
        org = session.get(Organization, org_id)
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found")
        target_ids = [t.id for t in org.targets]
        scans = session.query(Scan).filter(Scan.target_id.in_(target_ids)).all() if target_ids else []
        scan_ids = [s.id for s in scans]
        findings = (
            session.query(Finding)
            .filter(Finding.scan_id.in_(scan_ids), Finding.is_suppressed == False)
            .all()
            if scan_ids else []
        )
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        return {
            "org_id": org.id,
            "name": org.name,
            "targets": [t.input for t in org.targets],
            "scan_count": len(scans),
            "active_findings": len(findings),
            "severity_counts": sev_counts,
        }
    finally:
        session.close()


class PolicyCheckRequest(BaseModel):
    policy: Optional[dict] = None


@router.post("/api/scan/{scan_id}/policy-check")
async def api_policy_check(scan_id: int, req: PolicyCheckRequest | None = None, _role: str = Depends(require_role("viewer"))):
    """Evaluate a scan against Policy-as-Code rules."""
    from core.db import get_session, Finding, Asset
    from utils.policy_engine import evaluate_policy
    session = get_session()
    try:
        findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
        assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
        return evaluate_policy(findings, assets, policy=(req.policy if req else None))
    finally:
        session.close()


class PruneRequest(BaseModel):
    older_than_days: int = 30
    dry_run: bool = False


@router.post("/api/admin/prune")
async def api_prune(req: PruneRequest, _role: str = Depends(require_role("admin"))):
    """Delete scans older than N days (admin only)."""
    from config import OUTPUT_DIR
    from core.db import get_session
    from utils.profiles import prune_old_scans
    session = get_session()
    try:
        return prune_old_scans(session, older_than_days=req.older_than_days, output_dir=OUTPUT_DIR, dry_run=req.dry_run)
    finally:
        session.close()


@router.get("/api/scan/{scan_id}/remediation")
async def get_remediation_plan(scan_id: int, _role: str = Depends(require_role("viewer"))):
    """Return strict, prioritized remediation playbooks and verification commands."""
    from core.db import get_session, Finding, Asset
    from utils.remediation_engine import generate_remediation_plan
    session = get_session()
    try:
        findings = session.query(Finding).filter(Finding.scan_id == scan_id, Finding.is_suppressed == False).all()
        assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
        return generate_remediation_plan(findings, assets, enrich_db=False)
    finally:
        session.close()
