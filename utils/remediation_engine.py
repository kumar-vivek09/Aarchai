"""Strict, accurate, verifiable remediation playbook generator for post-recon findings."""
from __future__ import annotations
import json
from pathlib import Path
from utils.criticality import compute_business_risk

_PLAYBOOKS: dict[str, dict] = {
    "git_exposed": {
        "steps": [
            "Block /.git/ access immediately in web server config (Nginx: `location ~ /\\.git { deny all; return 404; }`; Apache: `RedirectMatch 404 /\\.git`).",
            "Remove the .git directory from the public web root and deploy build artifacts only.",
            "Assume all repository history/secrets were downloaded: rotate any API keys, DB passwords, and tokens committed to git.",
        ],
        "verify": "curl -i -sS {url}  # Must return HTTP 403 or 404, never 'ref:'",
    },
    "env_exposed": {
        "steps": [
            "Deny access to dotfiles in web server config (Nginx: `location ~ /\\.env { deny all; return 404; }`).",
            "Move .env outside the document root or inject secrets via environment variables / secret manager.",
            "Immediately rotate every credential, JWT secret, and database password listed in the exposed .env file.",
        ],
        "verify": "curl -i -sS {url}  # Must return HTTP 403 or 404",
    },
    "backup_exposed": {
        "steps": [
            "Delete backup archives (.sql, .zip, .tar.gz) from the web root immediately.",
            "Configure web server rules to block .sql, .bak, .zip, and .tar.gz downloads.",
            "Store database backups in private, encrypted object storage with IAM restrictions.",
        ],
        "verify": "curl -I -sS {url}  # Must return HTTP 404",
    },
    "actuator_exposed": {
        "steps": [
            "Restrict Spring Boot Actuator endpoints in application.properties/yml: `management.endpoints.web.exposure.include=health`.",
            "Bind management endpoints to an internal admin port/network and require authentication.",
            "Rotate any secrets visible in /actuator/env or heapdump.",
        ],
        "verify": "curl -i -sS {url}  # Must return HTTP 401/403/404",
    },
    "cors_misconfiguration": {
        "steps": [
            "Replace wildcard/reflected `Access-Control-Allow-Origin` with an explicit server-side allowlist of trusted origins.",
            "Never combine `Access-Control-Allow-Credentials: true` with a reflected `Origin` header or `*`.",
            "Add `Vary: Origin` to responses that set dynamic CORS headers.",
        ],
        "verify": "curl -i -sS -H 'Origin: https://untrusted.invalid' {url}  # Must NOT echo untrusted origin",
    },
    "sql_injection": {
        "steps": [
            "Replace dynamic SQL string concatenation with parameterized queries / prepared statements (e.g., SQLAlchemy bind params, PDO prepared statements).",
            "Enforce strict type validation and least-privilege DB user permissions (no DBA/SUPER/FILE privileges for app user).",
            "Deploy WAF virtual patching only as a temporary control while patching application code.",
        ],
        "verify": "Re-run sqlmap or integration test with single-quote payload on {target}; verify no SQL error or boolean/time differential.",
    },
    "xss": {
        "steps": [
            "Apply context-aware output encoding (HTML body, attribute, JS, URL) using framework auto-escaping.",
            "Sanitize any rich HTML input with a strict allowlist (e.g., DOMPurify).",
            "Enforce a strict `Content-Security-Policy` (disable `unsafe-inline` and `unsafe-eval`) and set `HttpOnly` on session cookies.",
        ],
        "verify": "Send `<script>alert(1)</script>` to {target} and verify HTML-escaped output (`&lt;script&gt;`).",
    },
    "rce": {
        "steps": [
            "Isolate the affected service immediately and patch the vulnerable component/CVE.",
            "Eliminate OS shell invocation (`shell=True`, `exec`, `system`) or enforce strict allowlisted arguments via `subprocess` list args.",
            "Inspect host logs and processes for signs of post-exploitation.",
        ],
        "verify": "Verify patched version on {target} and re-run targeted Nuclei/unit test.",
    },
    "weak_ssl_protocol": {
        "steps": [
            "Disable TLS 1.0 and TLS 1.1 in TLS config (Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`; Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`).",
            "Reload the web server/load balancer configuration.",
        ],
        "verify": "openssl s_client -connect {host}:{port} -tls1_1  # Handshake must fail",
    },
    "weak_cipher": {
        "steps": [
            "Remove RC4, 3DES, CBC, and export ciphers; enforce AEAD ciphers (`ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305`).",
            "Set `ssl_prefer_server_ciphers on;` (Nginx) or equivalent.",
        ],
        "verify": "sslscan {host}:{port}  # Confirm only strong TLS 1.2/1.3 AEAD ciphers remain",
    },
    "ssl_issue": {
        "steps": [
            "Enforce TLS 1.2+ with modern AEAD cipher suites and valid CA-signed certificates.",
            "Enable HSTS (`Strict-Transport-Security: max-age=31536000; includeSubDomains`).",
        ],
        "verify": "testssl.sh --severity HIGH {host}:{port}",
    },
    "s3_bucket_found": {
        "steps": [
            "Enable S3 Block Public Access on the bucket (`aws s3api put-public-access-block --bucket <name> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`).",
            "Audit bucket policy and ACLs to remove `AllUsers` / `AuthenticatedUsers` grants.",
        ],
        "verify": "curl -I -sS {url}  # Must return HTTP 403 Forbidden",
    },
    "cloud_metadata_exposed": {
        "steps": [
            "Enforce IMDSv2 (require session tokens): `aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required`.",
            "Block outbound requests to 169.254.169.254 from application containers/SSRF-prone services.",
        ],
        "verify": "curl -i -sS http://169.254.169.254/latest/meta-data/  # Must return HTTP 401 without IMDSv2 token",
    },
    "docker_registry_exposed": {
        "steps": [
            "Enable registry authentication (htpasswd/token auth) and TLS client certificates, or bind port 5000 to localhost/VPN only.",
            "Audit pushed images for embedded credentials.",
        ],
        "verify": "curl -i -sS {url}  # Must return HTTP 401 Unauthorized",
    },
    "k8s_api_exposed": {
        "steps": [
            "Disable anonymous access (`--anonymous-auth=false` on kube-apiserver and kubelet) and enable RBAC.",
            "Restrict API server port 6443 / kubelet 10250/10255 to control-plane/VPN CIDRs via firewall/security group.",
        ],
        "verify": "curl -k -i -sS {url}  # Must return HTTP 401/403 or connection refused externally",
    },
    "graphql_introspection": {
        "steps": [
            "Disable GraphQL introspection in production (e.g., Apollo `introspection: false`, Graphene/Strawberry schema config).",
            "Enforce query depth/complexity limits and disable batching if not required.",
        ],
        "verify": "curl -sS -X POST {url} -H 'Content-Type: application/json' -d '{{\"query\":\"{{__schema{{types{{name}}}}}}\"}}'  # Must reject __schema",
    },
    "api_spec_exposed": {
        "steps": [
            "Restrict /swagger.json, /openapi.json, /docs, and /redoc to authenticated internal users or disable in production.",
        ],
        "verify": "curl -I -sS {url}  # Must return HTTP 401/403/404",
    },
    "subdomain_takeover": {
        "steps": [
            "Delete the dangling CNAME/A DNS record immediately, or reclaim the target resource on the cloud/SaaS provider.",
        ],
        "verify": "dig +short CNAME {host}  # Verify dangling CNAME is removed",
    },
    "smb_signing_disabled": {
        "steps": [
            "Enable and require SMB signing via Group Policy: `Microsoft network server: Digitally sign communications (always)` = Enabled.",
        ],
        "verify": "nmap -p 445 --script smb2-security-mode {host}  # Must show 'Message signing enabled and required'",
    },
    "smb_null_session": {
        "steps": [
            "Disable anonymous SMB enumeration (`RestrictAnonymous = 1/2` in LSA policy, or `restrict anonymous = 2` in Samba smb.conf).",
        ],
        "verify": "smbclient -L {host} -N  # Anonymous listing must fail",
    },
    "ad_anonymous_ldap": {
        "steps": [
            "Disable anonymous LDAP binds by setting `dsHeuristics` / restricting `Anonymous Logon` permissions in Active Directory.",
        ],
        "verify": "ldapsearch -x -H ldap://{host} -b '' -s base  # Anonymous query must fail",
    },
    "asrep_roasting": {
        "steps": [
            "Enable Kerberos pre-authentication (`Do not require Kerberos preauthentication` = unchecked) on all AD user accounts.",
            "Force immediate password reset with strong 16+ char passphrases for affected accounts.",
        ],
        "verify": "Re-run GetNPUsers.py against {host}; verify 0 AS-REP hashes returned.",
    },
    "wordpress_user_enum": {
        "steps": [
            "Restrict `/wp-json/wp/v2/users` for unauthenticated requests via security plugin or `rest_authentication_errors` filter.",
        ],
        "verify": "curl -i -sS {url}  # Must return HTTP 401/403",
    },
}


def build_strict_remediation(finding, assets: list | None = None) -> dict:
    """Build a strict, accurate remediation playbook for a single finding."""
    ftype = (getattr(finding, "finding_type", "") or "").lower()
    host = getattr(finding, "host", None) or "<TARGET_HOST>"
    port = getattr(finding, "port", None) or 443
    url = getattr(finding, "url", None) or f"https://{host}"
    target_str = url if getattr(finding, "url", None) else f"{host}:{port}"
    cves = getattr(finding, "cve_ids", None) or []

    pb = _PLAYBOOKS.get(ftype)
    if pb:
        steps = list(pb["steps"])
        verify = pb["verify"].format(url=url, host=host, port=port, target=target_str)
    else:
        existing = (getattr(finding, "remediation", None) or "").strip()
        steps = [
            existing if existing else f"Patch or restrict the affected service ({ftype or 'finding'}) on {target_str}.",
            "Apply vendor security updates and verify least-privilege network exposure.",
        ]
        verify = f"Re-scan {target_str} with {getattr(finding, 'tool', 'aarchai')} to confirm remediation."

    if cves:
        steps.insert(0, f"Patch/upgrade the affected software to resolve {', '.join(cves[:5])} (check vendor advisory for fixed version).")

    risk = compute_business_risk(finding, assets)
    formatted = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1)) + f"\nVerify: {verify}"

    return {
        "finding_id": getattr(finding, "id", None),
        "title": getattr(finding, "title", ""),
        "severity": finding.severity.value if hasattr(finding.severity, "value") else str(getattr(finding, "severity", "info")),
        "finding_type": ftype,
        "target": target_str,
        "cve_ids": cves,
        "business_risk_score": risk["business_risk_score"],
        "criticality": risk["criticality"],
        "strict_steps": steps,
        "verification_cmd": verify,
        "formatted_text": formatted,
    }


def generate_remediation_plan(findings: list, assets: list, out_dir: Path | str | None = None, enrich_db: bool = True) -> dict:
    """Generate a prioritized strict remediation plan for all active findings."""
    active = [f for f in findings if not getattr(f, "is_suppressed", False)]
    items = []
    for f in active:
        rem = build_strict_remediation(f, assets)
        if enrich_db and (not getattr(f, "remediation", None) or len(f.remediation.strip()) < 20):
            f.remediation = rem["formatted_text"]
        items.append(rem)

    items.sort(key=lambda x: x["business_risk_score"], reverse=True)
    plan = {
        "total_items": len(items),
        "items": items,
    }

    if out_dir:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "remediation_plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")

        md_lines = ["# Aarchai Strict Remediation Plan\n"]
        for idx, item in enumerate(items, 1):
            md_lines.append(f"## {idx}. [{item['severity'].upper()} | Risk {item['business_risk_score']}] {item['title']}")
            md_lines.append(f"- **Target:** `{item['target']}` (`{item['criticality']}`)")
            if item["cve_ids"]:
                md_lines.append(f"- **CVEs:** {', '.join(item['cve_ids'])}")
            for s_i, step in enumerate(item["strict_steps"], 1):
                md_lines.append(f"  {s_i}. {step}")
            md_lines.append(f"- **Verify Fix:** `{item['verification_cmd']}`\n")
        (out_path / "remediation_plan.md").write_text("\n".join(md_lines), encoding="utf-8")

    return plan
