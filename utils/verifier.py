"""Active, non-destructive verification / PoC replay + evidence bundle builder."""
from __future__ import annotations
from datetime import datetime, timezone
import shlex
import requests

_REDACT_HEADERS = {"authorization", "cookie", "x-api-key"}


def _sanitize_headers(headers: dict) -> dict:
    return {
        k: ("***REDACTED***" if k.lower() in _REDACT_HEADERS else v)
        for k, v in (headers or {}).items()
    }


def _build_curl(method: str, url: str, headers: dict | None = None) -> str:
    parts = ["curl", "-i", "-sS", "-X", method.upper()]
    for k, v in _sanitize_headers(headers or {}).items():
        parts.extend(["-H", f"{k}: {v}"])
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def verify_single_finding(f, timeout: int = 8) -> tuple[bool, dict | None]:
    """Run benign HTTP verification for a single finding and return (confirmed, evidence_bundle)."""
    url = getattr(f, "url", None)
    if not url or not str(url).startswith(("http://", "https://")):
        return False, None

    ftype = (getattr(f, "finding_type", "") or "").lower()
    if ftype == "cors_misconfiguration":
        return _verify_cors(url, timeout)
    if ftype in ("git_exposed", "env_exposed", "phpinfo_exposed", "actuator_exposed", "docker_registry_exposed"):
        return _verify_exposed_file(url, ftype, timeout)
    return False, None


def verify_findings(findings: list, jm=None, timeout: int = 8) -> int:
    """Verify eligible findings with benign HTTP checks and attach evidence bundles."""
    verified_count = 0
    for f in findings:
        if getattr(f, "is_suppressed", False):
            continue
        ok, bundle = verify_single_finding(f, timeout=timeout)
        if ok and bundle:
            verified_count += 1
            f.triage_status = "confirmed"
            f.evidence_bundle = bundle
            f.raw_output = f"{f.raw_output or ''}\n[Verified] {bundle.get('summary', '')}".strip()
            if jm:
                jm.log_ok(f"Verified finding #{getattr(f, 'id', '?')}: {f.title[:50]}")
    return verified_count


def reverify_finding(f, session=None, timeout: int = 8) -> dict:
    """Re-test a single finding to check if a fix resolved it or if it is still vulnerable."""
    url = getattr(f, "url", None)
    if not url or not str(url).startswith(("http://", "https://")):
        return {
            "finding_id": getattr(f, "id", None),
            "status": "unsupported",
            "still_vulnerable": None,
            "reason": "Finding has no HTTP/HTTPS URL for automated replay",
        }

    ok, bundle = verify_single_finding(f, timeout=timeout)
    if ok and bundle:
        f.triage_status = "confirmed"
        f.is_suppressed = False
        f.evidence_bundle = bundle
        status = "still_vulnerable"
    else:
        f.triage_status = "false_positive"
        f.is_suppressed = True
        status = "resolved"

    if session is not None:
        session.commit()

    return {
        "finding_id": getattr(f, "id", None),
        "status": status,
        "still_vulnerable": ok,
        "evidence_bundle": bundle,
    }


def _verify_cors(url: str, timeout: int) -> tuple[bool, dict | None]:
    test_origin = "https://verify-cors.aarchai.invalid"
    req_headers = {"Origin": test_origin}
    try:
        resp = requests.get(url, headers=req_headers, timeout=timeout, allow_redirects=False)
        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")
        if test_origin in acao or (acao == "*" and acac.lower() == "true"):
            summary = f"Reflected ACAO={acao} ACAC={acac}"
            return True, {
                "verified": True,
                "verified_at": datetime.now(timezone.utc).isoformat(),
                "method": "GET",
                "url": url,
                "request_headers": _sanitize_headers(req_headers),
                "status_code": resp.status_code,
                "response_headers": {"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": acac},
                "response_snippet": (resp.text or "")[:300],
                "curl_command": _build_curl("GET", url, req_headers),
                "summary": summary,
            }
    except Exception:
        pass
    return False, None


def _verify_exposed_file(url: str, ftype: str, timeout: int) -> tuple[bool, dict | None]:
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
        if resp.status_code not in (200, 206):
            return False, None
        body = (resp.text or "")[:1000]
        matched = False
        if ftype == "git_exposed" and "ref:" in body:
            matched = True
        elif ftype == "env_exposed" and "=" in body and "<!doctype" not in body.lower():
            matched = True
        elif ftype == "phpinfo_exposed" and "php version" in body.lower():
            matched = True
        elif ftype == "actuator_exposed" and ("propertysources" in body.lower() or "status" in body.lower()):
            matched = True
        elif ftype == "docker_registry_exposed" and "repositories" in body.lower():
            matched = True

        if matched:
            summary = f"HTTP {resp.status_code} confirmed {ftype}"
            return True, {
                "verified": True,
                "verified_at": datetime.now(timezone.utc).isoformat(),
                "method": "GET",
                "url": url,
                "request_headers": {},
                "status_code": resp.status_code,
                "response_snippet": body[:300],
                "curl_command": _build_curl("GET", url),
                "summary": summary,
            }
    except Exception:
        pass
    return False, None
