"""Slack, Discord, Teams, webhook, and email alert notifications for new findings."""
from __future__ import annotations
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests
import os
from config import (
    DISCORD_WEBHOOK_URL,
    TEAMS_WEBHOOK_URL,
    GENERIC_WEBHOOK_URL,
    ALERT_MIN_SEVERITY,
)

SLACK_WEBHOOK   = os.getenv("SLACK_WEBHOOK_URL", "")
SMTP_HOST       = os.getenv("SMTP_HOST", "")
SMTP_PORT       = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER       = os.getenv("SMTP_USER", "")
SMTP_PASS       = os.getenv("SMTP_PASS", "")
ALERT_EMAIL_TO  = os.getenv("ALERT_EMAIL_TO", "")

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def filter_alertable_findings(new_findings: list, min_severity: str | None = None) -> list:
    """Filter findings meeting min_severity threshold or flagged in CISA KEV."""
    min_sev = (min_severity or ALERT_MIN_SEVERITY or "high").lower()
    threshold = _SEV_ORDER.index(min_sev) if min_sev in _SEV_ORDER else 1
    out = []
    for f in new_findings:
        sev = (f.get("severity") or "info").lower()
        if f.get("in_cisa_kev"):
            out.append(f)
        elif sev in _SEV_ORDER and _SEV_ORDER.index(sev) <= threshold:
            out.append(f)
    return out


def notify_new_findings(target: str, scan_id: int, new_findings: list, min_severity: str | None = None):
    """Send alerts for new findings meeting severity threshold or CISA KEV."""
    matched = filter_alertable_findings(new_findings, min_severity=min_severity)
    if not matched:
        return

    critical = [f for f in matched if (f.get("severity") or "").lower() == "critical"]
    high     = [f for f in matched if (f.get("severity") or "").lower() == "high"]
    summary  = _build_summary(target, scan_id, matched, critical, high)

    if SLACK_WEBHOOK:
        _send_slack(target, scan_id, critical, high, summary)
    if DISCORD_WEBHOOK_URL:
        _send_discord(target, scan_id, summary)
    if TEAMS_WEBHOOK_URL:
        _send_teams(target, scan_id, summary)
    if GENERIC_WEBHOOK_URL:
        _send_generic_webhook(target, scan_id, matched)
    if SMTP_HOST and ALERT_EMAIL_TO:
        _send_email(target, scan_id, summary)


def _build_summary(target, scan_id, matched, critical, high) -> str:
    lines = [
        f"Aarchai Alert — New findings on {target} (Scan #{scan_id})",
        f"Total matched: {len(matched)} (Critical: {len(critical)}, High: {len(high)})",
        "",
    ]
    for f in matched[:10]:
        sev = (f.get("severity") or "").upper()
        kev = " [KEV]" if f.get("in_cisa_kev") else ""
        lines.append(f"[{sev}]{kev} {f.get('title', '')} — {f.get('host', '')}")
    return "\n".join(lines)


def _send_slack(target, scan_id, critical, high, summary):
    try:
        colour = "danger" if critical else "warning"
        payload = {
            "attachments": [{
                "color": colour,
                "title": f":rotating_light: Aarchai: {len(critical)} critical, {len(high)} high on {target}",
                "text": summary,
                "footer": f"Scan #{scan_id} | Aarchai",
            }]
        }
        requests.post(SLACK_WEBHOOK, json=payload, timeout=10)
    except Exception as e:
        print(f"[notifier] Slack error: {e}")


def _send_discord(target: str, scan_id: int, summary: str):
    try:
        requests.post(DISCORD_WEBHOOK_URL, json={"content": f"**Aarchai Scan #{scan_id} ({target})**\n```\n{summary[:1800]}\n```"}, timeout=10)
    except Exception as e:
        print(f"[notifier] Discord error: {e}")


def _send_teams(target: str, scan_id: int, summary: str):
    try:
        requests.post(TEAMS_WEBHOOK_URL, json={"title": f"Aarchai Alert: {target} (Scan #{scan_id})", "text": summary}, timeout=10)
    except Exception as e:
        print(f"[notifier] Teams error: {e}")


def _send_generic_webhook(target: str, scan_id: int, matched: list):
    try:
        requests.post(GENERIC_WEBHOOK_URL, json={"target": target, "scan_id": scan_id, "findings": matched}, timeout=10)
    except Exception as e:
        print(f"[notifier] Webhook error: {e}")


def _send_email(target, scan_id, summary):
    try:
        msg = MIMEMultipart()
        msg["From"]    = SMTP_USER
        msg["To"]      = ALERT_EMAIL_TO
        msg["Subject"] = f"[Aarchai Alert] New findings on {target} — Scan #{scan_id}"
        msg.attach(MIMEText(summary, "plain"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as srv:
            srv.starttls()
            srv.login(SMTP_USER, SMTP_PASS)
            srv.send_message(msg)
    except Exception as e:
        print(f"[notifier] Email error: {e}")
