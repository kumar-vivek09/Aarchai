"""Web UI Authentication and Role-Based Access Control (RBAC)."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import time
from typing import Optional
from fastapi import Depends, Header, HTTPException
import config

ROLE_LEVEL = {"viewer": 1, "analyst": 2, "admin": 3}


def issue_token(role: str, ttl_seconds: int = 86400) -> str:
    """Issue an HMAC-SHA256 signed bearer token for a valid role."""
    if role not in ROLE_LEVEL:
        raise ValueError(f"Unknown role: {role}")
    payload = {"role": role, "exp": int(time.time()) + ttl_seconds}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(config.WEB_AUTH_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_token(token: str) -> Optional[str]:
    """Validate either a configured static API token or an HMAC-signed token."""
    if not token:
        return None
    for role, expected in (
        ("admin", config.WEB_ADMIN_TOKEN),
        ("analyst", config.WEB_ANALYST_TOKEN),
        ("viewer", config.WEB_VIEWER_TOKEN),
    ):
        if expected and hmac.compare_digest(token, expected):
            return role

    if "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    expected_sig = hmac.new(config.WEB_AUTH_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
        if payload.get("exp", 0) < time.time():
            return None
        role = payload.get("role")
        return role if role in ROLE_LEVEL else None
    except Exception:
        return None


def require_role(min_role: str):
    """FastAPI dependency enforcing RBAC when AARCHAI_WEB_AUTH_ENABLED=true."""
    def _dep(
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
    ) -> str:
        if not config.WEB_AUTH_ENABLED:
            return "admin"

        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        elif x_api_key:
            token = x_api_key.strip()

        role = verify_token(token)
        if not role:
            raise HTTPException(status_code=401, detail="Authentication required")
        if ROLE_LEVEL[role] < ROLE_LEVEL[min_role]:
            raise HTTPException(status_code=403, detail=f"Requires {min_role} role")
        return role

    return _dep
