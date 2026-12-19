"""Closed-loop hypothesis engine: generates and tests targeted follow-up probes from scan context."""
from __future__ import annotations
import json
from pathlib import Path
import requests
from normalizer.dedup import make_hash
from utils.verifier import verify_single_finding


def generate_hypotheses(findings: list, assets: list, target_host: str) -> list[dict]:
    """Derive testable security hypotheses from discovered tech stack, assets, and findings."""
    hypotheses: list[dict] = []
    seen_ids: set[str] = set()

    techs = set()
    urls = set()
    for a in assets:
        for t in (getattr(a, "tech_stack", None) or []):
            techs.add(str(t).lower())
        if getattr(a, "asset_type", "") == "url" and getattr(a, "value", None):
            urls.add(str(a.value).rstrip("/"))

    base_url = next(iter(sorted(urls)), f"https://{target_host}")

    def _add(hid: str, trigger: str, hypothesis: str, action: str, url: str, ftype: str):
        if hid not in seen_ids:
            seen_ids.add(hid)
            hypotheses.append({
                "id": hid,
                "trigger": trigger,
                "hypothesis": hypothesis,
                "action": action,
                "url": url,
                "finding_type": ftype,
            })

    # 1. WordPress follow-up
    if "wordpress" in techs or any("wordpress" in (getattr(f, "title", "") or "").lower() for f in findings):
        _add(
            "wp_user_enum",
            "WordPress detected",
            "WordPress REST API may expose user accounts at /wp-json/wp/v2/users",
            "http_probe",
            f"{base_url}/wp-json/wp/v2/users",
            "wordpress_user_enum",
        )

    # 2. Spring / Java Actuator follow-up
    if any("spring" in t or "java" in t for t in techs) or any("actuator" in (getattr(f, "url", "") or "").lower() for f in findings):
        _add(
            "spring_actuator_env",
            "Spring/Actuator indicator",
            "Spring Boot Actuator /actuator/env may leak environment secrets",
            "http_probe",
            f"{base_url}/actuator/env",
            "actuator_exposed",
        )

    # 3. API spec -> GraphQL follow-up
    if any(getattr(f, "finding_type", "") == "api_spec_exposed" for f in findings):
        _add(
            "api_graphql_probe",
            "API specification discovered",
            "API surface may also expose an unauthenticated GraphQL introspection endpoint",
            "graphql_probe",
            f"{base_url}/graphql",
            "graphql_introspection",
        )

    # 4. Unverified high-signal HTTP findings -> PoC evidence verification
    for f in findings:
        if getattr(f, "is_suppressed", False):
            continue
        ftype = getattr(f, "finding_type", "") or ""
        if ftype in ("cors_misconfiguration", "git_exposed", "env_exposed") and not getattr(f, "evidence_bundle", None):
            if getattr(f, "url", None):
                _add(
                    f"verify_{getattr(f, 'id', id(f))}",
                    f"Unverified {ftype}",
                    f"Verify {ftype} at {f.url} with benign replay probe",
                    "verify_finding",
                    f.url,
                    ftype,
                )

    return hypotheses


def run_hypothesis_loop(target, scan_id: int, session, jm=None, out_dir=None, scope=None, timeout: int = 6) -> list[dict]:
    """Execute generated hypotheses, store confirmed follow-up findings, and save hypotheses.json."""
    from core.db import Asset, Finding as DBFinding

    findings = session.query(DBFinding).filter(DBFinding.scan_id == scan_id).all()
    assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
    hypotheses = generate_hypotheses(findings, assets, target.host)

    existing_hashes = {f.fingerprint_hash for f in findings if f.fingerprint_hash}
    results = []
    new_count = 0

    for h in hypotheses:
        if scope and not scope.is_in_scope(target.host):
            results.append({**h, "outcome": "skipped_out_of_scope"})
            continue

        outcome = "not_vulnerable"
        try:
            if h["action"] == "verify_finding":
                target_f = next((f for f in findings if f.url == h["url"] and f.finding_type == h["finding_type"]), None)
                if target_f:
                    ok, bundle = verify_single_finding(target_f, timeout=timeout)
                    if ok and bundle:
                        target_f.triage_status = "confirmed"
                        target_f.evidence_bundle = bundle
                        outcome = "confirmed_existing"

            elif h["action"] == "http_probe":
                resp = requests.get(h["url"], timeout=timeout, allow_redirects=False)
                if resp.status_code == 200:
                    body = resp.text[:1500]
                    is_hit = (
                        (h["finding_type"] == "wordpress_user_enum" and '"slug"' in body)
                        or (h["finding_type"] == "actuator_exposed" and "propertysources" in body.lower())
                    )
                    if is_hit:
                        fh = make_hash("hypothesis", target.host, h["finding_type"], h["url"])
                        if fh not in existing_hashes:
                            existing_hashes.add(fh)
                            session.add(DBFinding(
                                scan_id=scan_id,
                                tool="aarchai-hypothesis",
                                finding_type=h["finding_type"],
                                title=f"[Hypothesis Confirmed] {h['hypothesis']}",
                                severity="high" if h["finding_type"] == "actuator_exposed" else "medium",
                                host=target.host,
                                url=h["url"],
                                description=h["hypothesis"],
                                raw_output=body[:1000],
                                fingerprint_hash=fh,
                                confidence_score=85,
                                triage_status="confirmed",
                            ))
                            new_count += 1
                        outcome = "confirmed_new_finding"

            elif h["action"] == "graphql_probe":
                resp = requests.post(
                    h["url"],
                    json={"query": "{ __schema { types { name } } }"},
                    timeout=timeout,
                )
                if resp.status_code in (200, 400) and "__schema" in (resp.text or ""):
                    fh = make_hash("hypothesis", target.host, "graphql_introspection", h["url"])
                    if fh not in existing_hashes:
                        existing_hashes.add(fh)
                        session.add(DBFinding(
                            scan_id=scan_id,
                            tool="aarchai-hypothesis",
                            finding_type="graphql_introspection",
                            title=f"[Hypothesis Confirmed] GraphQL Introspection at {h['url']}",
                            severity="medium",
                            host=target.host,
                            url=h["url"],
                            description="Closed-loop hypothesis probe confirmed GraphQL introspection.",
                            raw_output=(resp.text or "")[:1000],
                            fingerprint_hash=fh,
                            confidence_score=85,
                            triage_status="confirmed",
                        ))
                        new_count += 1
                    outcome = "confirmed_new_finding"
        except Exception as e:
            outcome = f"error: {e}"

        results.append({**h, "outcome": outcome})

    session.commit()
    if jm and results:
        jm.log_ok(f"Hypothesis loop: tested {len(results)} hypotheses, {new_count} new finding(s)")

    if out_dir:
        (Path(out_dir) / "hypotheses.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results
