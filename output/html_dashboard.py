"""Generate a self-contained HTML dashboard."""
from __future__ import annotations
import json
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup
from config import TEMPLATES_DIR

_SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def _safe_json_for_html(data) -> Markup:
    raw = json.dumps(data, default=str)
    escaped = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return Markup(escaped)


def generate_dashboard(findings: list, assets: list, scan_id: int, target, out_dir: Path, diff_summary: dict | None = None):
    out_dir = Path(out_dir)
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    tmpl = env.get_template("dashboard.html")

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    def _sev_key(x):
        sev = x.severity.value if hasattr(x.severity, "value") else str(x.severity or "info")
        return _SEV_ORDER.index(sev) if sev in _SEV_ORDER else len(_SEV_ORDER)

    findings_data = []
    for f in sorted(findings, key=_sev_key):
        findings_data.append({
            "severity":     f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "tool":         f.tool,
            "finding_type": f.finding_type,
            "title":        f.title,
            "host":         f.host or "",
            "port":         f.port or "",
            "url":          f.url or "",
            "cve_ids":      f.cve_ids or [],
            "cvss_score":   f.cvss_score,
            "description":  f.description or "",
            "remediation":  f.remediation or "",
        })

    screenshots = [
        {"url": a.get("value", ""), "path": f"screenshots/{Path(a['screenshot_path']).name}"}
        for a in assets if a.get("screenshot_path")
    ]

    html = tmpl.render(
        scan_id=scan_id,
        target=target.value,
        target_type=target.type,
        findings=findings_data,
        assets=assets,
        screenshots=screenshots,
        diff_summary=diff_summary,
        sev_counts=sev_counts,
        total_findings=len(findings),
        total_assets=len(assets),
        findings_json=_safe_json_for_html(findings_data),
    )
    (out_dir / "dashboard.html").write_text(html, encoding="utf-8")
