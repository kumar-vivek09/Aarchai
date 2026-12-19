"""Environment and dependency healthcheck (`aarchai.py doctor`)."""
from __future__ import annotations
import importlib
import shutil
from pathlib import Path

REQUIRED_PACKAGES = [
    "click", "sqlalchemy", "alembic", "fastapi", "uvicorn",
    "jinja2", "requests", "aiohttp", "networkx", "tenacity", "rich",
]

OPTIONAL_PACKAGES = [
    "weasyprint", "playwright", "celery", "redis", "shodan", "google.genai",
]

EXTERNAL_BINARIES = [
    "nmap", "nuclei", "httpx", "subfinder", "amass", "dnsx",
    "gobuster", "nikto", "wafw00f", "whatweb", "sqlmap", "wpscan",
    "sslscan", "testssl.sh", "gitleaks", "trivy", "kerbrute", "smbclient",
]

WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
]


def run_doctor() -> dict:
    """Inspect Python deps, external binaries, wordlists, DB, Redis, and API keys."""
    from config import (
        DB_URL, REDIS_URL, LLM_PROVIDER,
        SHODAN_API_KEY, VIRUSTOTAL_API_KEY, NVD_API_KEY,
        GOOGLE_API_KEY, OPENAI_API_KEY,
    )

    py_pkgs = {}
    for pkg in REQUIRED_PACKAGES + OPTIONAL_PACKAGES:
        try:
            importlib.import_module(pkg)
            py_pkgs[pkg] = True
        except Exception:
            py_pkgs[pkg] = False

    binaries = {b: (shutil.which(b) is not None) for b in EXTERNAL_BINARIES}
    wordlists = {w: Path(w).exists() for w in WORDLISTS}

    db_ok, db_msg = _check_db(DB_URL)
    redis_ok, redis_msg = _check_redis(REDIS_URL)

    api_keys = {
        "SHODAN_API_KEY": bool(SHODAN_API_KEY),
        "VIRUSTOTAL_API_KEY": bool(VIRUSTOTAL_API_KEY),
        "NVD_API_KEY": bool(NVD_API_KEY),
        "GOOGLE_API_KEY": bool(GOOGLE_API_KEY),
        "OPENAI_API_KEY": bool(OPENAI_API_KEY),
    }

    return {
        "python_packages": py_pkgs,
        "binaries": binaries,
        "wordlists": wordlists,
        "database": {"ok": db_ok, "detail": db_msg},
        "redis": {"ok": redis_ok, "detail": redis_msg},
        "llm_provider": LLM_PROVIDER,
        "api_keys": api_keys,
    }


def _check_db(db_url: str) -> tuple[bool, str]:
    try:
        from sqlalchemy import create_engine, text
        eng = create_engine(db_url, pool_pre_ping=True)
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as e:
        return False, str(e)


def _check_redis(redis_url: str) -> tuple[bool, str]:
    try:
        import redis
        client = redis.from_url(redis_url, socket_connect_timeout=2)
        client.ping()
        return True, "connected"
    except Exception as e:
        return False, str(e)
