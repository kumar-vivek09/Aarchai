"""Natural-language security copilot over the scan database and attack graph."""
from __future__ import annotations
import json
from config import (
    LLM_PROVIDER, OLLAMA_URL, OLLAMA_MODEL,
    OPENAI_API_KEY, OPENAI_MODEL, GOOGLE_API_KEY, GOOGLE_MODEL,
)
from utils.choke_points import compute_choke_points
from utils.criticality import compute_business_risk


def ask_scan_copilot(scan_id: int, question: str, session) -> dict:
    """Answer natural-language security questions grounded in scan DB & attack graph."""
    from core.db import Scan, Target, Asset, Finding, AttackPath
    from diff_engine.diff import compute_diff_for_scan

    scan = session.get(Scan, scan_id)
    if not scan:
        return {"error": f"Scan #{scan_id} not found"}

    target = session.get(Target, scan.target_id) if scan.target_id else None
    findings = (
        session.query(Finding)
        .filter(Finding.scan_id == scan_id, Finding.is_suppressed == False)
        .all()
    )
    assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
    paths = session.query(AttackPath).filter(AttackPath.scan_id == scan_id).all()
    choke = compute_choke_points(findings, assets, target_label=target.input if target else "target")
    diff = compute_diff_for_scan(session, scan_id)

    scored_findings = []
    for f in findings:
        risk = compute_business_risk(f, assets)
        scored_findings.append({
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "tool": f.tool,
            "host": f.host,
            "url": f.url,
            "cve_ids": f.cve_ids or [],
            "in_cisa_kev": f.in_cisa_kev,
            "correlated_confidence": f.correlated_confidence,
            "business_risk_score": risk["business_risk_score"],
            "criticality": risk["criticality"],
        })
    scored_findings.sort(key=lambda x: x["business_risk_score"], reverse=True)

    context = {
        "scan_id": scan_id,
        "target": target.input if target else "unknown",
        "total_active_findings": len(scored_findings),
        "top_findings": scored_findings[:25],
        "choke_points": choke,
        "attack_paths": [
            {
                "path_id": p.path_id,
                "entry_node": p.entry_node,
                "target_node": p.target_node,
                "severity": p.severity,
                "techniques": p.techniques or [],
            }
            for p in paths
        ],
        "diff_summary": {
            "prev_scan_id": diff["prev_scan_id"],
            "new_count": len(diff["new"]),
            "resolved_count": len(diff["resolved"]),
        } if diff else None,
        "asset_count": len(assets),
    }

    prompt = (
        f"You are Aarchai Security Copilot. Answer the user's question accurately using ONLY the scan context below.\n\n"
        f"USER QUESTION: {question}\n\n"
        f"SCAN CONTEXT:\n{json.dumps(context, indent=2, default=str)}\n\n"
        f"Provide a concise, specific, actionable answer referencing finding IDs, hosts, CVEs, or choke points."
    )

    handler = COPILOT_PROVIDERS.get((LLM_PROVIDER or "").lower(), _stub_copilot)
    answer = handler(prompt, context, question)

    return {
        "scan_id": scan_id,
        "question": question,
        "answer": answer,
        "provider": LLM_PROVIDER or "stub",
        "choke_points": choke.get("choke_points", []),
        "top_findings": scored_findings[:5],
    }


def _stub_copilot(prompt: str, context: dict, question: str) -> str:
    q = (question or "").lower()
    lines = [f"Aarchai Copilot (offline summary for Scan #{context['scan_id']} — {context['target']}):"]
    if "choke" in q or "fix" in q or "priorit" in q or "break" in q:
        lines.append(context["choke_points"].get("summary", ""))
        for cp in context["choke_points"].get("choke_points", []):
            lines.append(f"- #{cp['finding_id']} [{cp['severity'].upper()}] {cp['title']} (breaks {cp['paths_broken']} path(s), cumulative {cp['cumulative_reduction_pct']}%)")
    elif "diff" in q or "chang" in q or "new" in q or "resolv" in q:
        d = context.get("diff_summary")
        if d:
            lines.append(f"Compared to Scan #{d['prev_scan_id']}: +{d['new_count']} new, -{d['resolved_count']} resolved.")
        else:
            lines.append("No previous scan available for diff comparison.")
    elif "path" in q or "attack" in q or "chain" in q:
        aps = context.get("attack_paths", [])
        lines.append(f"Recorded attack paths: {len(aps)}")
        for ap in aps[:5]:
            lines.append(f"- {ap['path_id']}: {ap['entry_node']} -> {ap['target_node']} [{ap['severity']}]")
    else:
        lines.append(f"Active findings: {context['total_active_findings']} | Assets: {context['asset_count']}")
        for f in context["top_findings"][:5]:
            lines.append(f"- #{f['id']} [{f['severity'].upper()} | Risk {f['business_risk_score']}] {f['title']} ({f['host'] or f['url'] or ''})")
    return "\n".join(lines)


def _google_copilot(prompt: str, context: dict, question: str) -> str:
    try:
        from google import genai
        if not GOOGLE_API_KEY:
            raise ValueError("GOOGLE_API_KEY missing")
        client = genai.Client(api_key=GOOGLE_API_KEY)
        resp = client.models.generate_content(model=GOOGLE_MODEL, contents=prompt)
        return resp.text
    except Exception:
        return _stub_copilot(prompt, context, question)


def _ollama_copilot(prompt: str, context: dict, question: str) -> str:
    import requests
    try:
        resp = requests.post(
            f"{OLLAMA_URL}/api/generate",
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=120,
        )
        resp.raise_for_status()
        return resp.json().get("response", "")
    except Exception:
        return _stub_copilot(prompt, context, question)


def _openai_copilot(prompt: str, context: dict, question: str) -> str:
    import requests
    try:
        if not OPENAI_API_KEY:
            raise ValueError("OPENAI_API_KEY missing")
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
            json={
                "model": OPENAI_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 1200,
                "temperature": 0.2,
            },
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return _stub_copilot(prompt, context, question)


COPILOT_PROVIDERS = {
    "google": _google_copilot,
    "ollama": _ollama_copilot,
    "openai": _openai_copilot,
    "stub": _stub_copilot,
}
