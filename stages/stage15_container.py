"""Stage 15 — Container, Kubernetes & Registry Exposure Detection."""
from __future__ import annotations
import asyncio
import json
from normalizer.schema import NormalizedFinding, Severity
from normalizer.dedup import make_hash


def run(target, scan_id, session, jm, fast=False, out_dir=None, auth=None, scope=None):
    return asyncio.run(_run_async(target, scan_id, session, jm, fast, out_dir))


async def _run_async(target, scan_id, session, jm, fast, out_dir):
    host = target.host
    jm.log_stage("stage15_container", f"Container / K8s exposure checks: {host}")

    tasks = [
        asyncio.create_task(_check_docker_registry(host, scan_id, jm)),
        asyncio.create_task(_check_k8s_api(host, scan_id, jm)),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    findings, assets = [], []
    for r in results:
        if not isinstance(r, Exception):
            f, a = r
            findings.extend(f)
            assets.extend(a)
        else:
            jm.log_warn(f"Container task error: {r}")

    jm.log_ok(f"Container/K8s: {len(findings)} findings, {len(assets)} assets")
    return findings, assets


async def _check_docker_registry(host: str, scan_id: int, jm):
    import aiohttp
    findings, assets = [], []
    urls = [f"https://{host}:5000/v2/_catalog", f"http://{host}:5000/v2/_catalog", f"https://{host}/v2/_catalog"]
    try:
        async with aiohttp.ClientSession() as sess:
            for url in urls:
                try:
                    async with sess.get(url, timeout=aiohttp.ClientTimeout(total=6), ssl=False) as resp:
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            if isinstance(data, dict) and "repositories" in data:
                                repos = data.get("repositories", [])
                                findings.append(NormalizedFinding(
                                    scan_id=scan_id,
                                    tool="aarchai-container",
                                    finding_type="docker_registry_exposed",
                                    title=f"Unauthenticated Docker Registry Exposed ({len(repos)} repos)",
                                    severity=Severity.critical,
                                    host=host,
                                    port=5000,
                                    url=url,
                                    description=f"Docker Registry v2 catalog is publicly readable at {url}. Repositories: {repos[:20]}",
                                    remediation="Enable authentication and TLS client certs on the Docker Registry.",
                                    raw_output=json.dumps(data)[:2000],
                                    fingerprint_hash=make_hash("docker_registry", host, url),
                                ))
                                assets.append({"type": "container_registry", "value": url, "source_tool": "aarchai-container"})
                                jm.log_finding("critical", findings[-1].title)
                                break
                except Exception:
                    pass
    except Exception as e:
        jm.log_warn(f"Docker registry check: {e}")
    return findings, assets


async def _check_k8s_api(host: str, scan_id: int, jm):
    import aiohttp
    findings, assets = [], []
    endpoints = [
        (f"https://{host}:6443/api/v1/namespaces", 6443),
        (f"http://{host}:8080/api/v1/namespaces", 8080),
        (f"http://{host}:10255/pods", 10255),
    ]
    try:
        async with aiohttp.ClientSession() as sess:
            for url, port in endpoints:
                try:
                    async with sess.get(url, timeout=aiohttp.ClientTimeout(total=6), ssl=False) as resp:
                        if resp.status == 200:
                            body = await resp.text(errors="replace")
                            if '"items"' in body or '"kind"' in body:
                                findings.append(NormalizedFinding(
                                    scan_id=scan_id,
                                    tool="aarchai-container",
                                    finding_type="k8s_api_exposed",
                                    title=f"Unauthenticated Kubernetes API/Kubelet Exposed on :{port}",
                                    severity=Severity.critical,
                                    host=host,
                                    port=port,
                                    url=url,
                                    description=f"Kubernetes endpoint {url} returned cluster/pod metadata without authentication.",
                                    remediation="Disable anonymous-auth on kube-apiserver/kubelet and restrict API ports via firewall.",
                                    raw_output=body[:2000],
                                    fingerprint_hash=make_hash("k8s_api", host, str(port)),
                                ))
                                assets.append({"type": "k8s_api", "value": url, "port": port, "source_tool": "aarchai-container"})
                                jm.log_finding("critical", findings[-1].title)
                except Exception:
                    pass
    except Exception as e:
        jm.log_warn(f"K8s API check: {e}")
    return findings, assets
