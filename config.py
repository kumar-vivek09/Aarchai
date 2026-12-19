"""Global configuration — loaded from .env"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

# Database
DB_URL = os.getenv("AARCHAI_DB_URL", "postgresql://aarchai:aarchai@localhost:5432/aarchai")

# Redis / Celery
REDIS_URL = os.getenv("AARCHAI_REDIS_URL", "redis://localhost:6379/0")

# API keys
SHODAN_API_KEY     = os.getenv("SHODAN_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
NVD_API_KEY        = os.getenv("NVD_API_KEY", "")

# LLM
LLM_PROVIDER   = os.getenv("LLM_PROVIDER", "stub")
OLLAMA_URL     = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL   = os.getenv("OLLAMA_MODEL", "llama3")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL   = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "")
GOOGLE_MODEL   = os.getenv("GOOGLE_MODEL", "gemini-2.5-flash")

# Paths & timeouts
TOOL_TIMEOUT = int(os.getenv("TOOL_TIMEOUT", "300"))
OUTPUT_DIR   = os.getenv("OUTPUT_DIR", "./reports")
BASE_DIR     = Path(__file__).parent
TEMPLATES_DIR = BASE_DIR / "templates"

# Web UI Auth & RBAC (opt-in via AARCHAI_WEB_AUTH_ENABLED=true)
WEB_AUTH_ENABLED  = os.getenv("AARCHAI_WEB_AUTH_ENABLED", "false").lower() in ("1", "true", "yes")
WEB_AUTH_SECRET   = os.getenv("AARCHAI_WEB_AUTH_SECRET", "aarchai-dev-secret-change-me")
WEB_ADMIN_TOKEN   = os.getenv("AARCHAI_ADMIN_TOKEN", "")
WEB_ANALYST_TOKEN = os.getenv("AARCHAI_ANALYST_TOKEN", "")
WEB_VIEWER_TOKEN  = os.getenv("AARCHAI_VIEWER_TOKEN", "")

# Notifications & Issue Trackers
DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "")
TEAMS_WEBHOOK_URL   = os.getenv("TEAMS_WEBHOOK_URL", "")
GENERIC_WEBHOOK_URL = os.getenv("WEBHOOK_URL", "")
ALERT_MIN_SEVERITY  = os.getenv("ALERT_MIN_SEVERITY", "high").lower()
JIRA_URL            = os.getenv("JIRA_URL", "")
JIRA_USER           = os.getenv("JIRA_USER", "")
JIRA_TOKEN          = os.getenv("JIRA_TOKEN", "")
JIRA_PROJECT        = os.getenv("JIRA_PROJECT", "")
GITHUB_TOKEN        = os.getenv("GITHUB_TOKEN", "")
GITHUB_REPO         = os.getenv("GITHUB_REPO", "")
