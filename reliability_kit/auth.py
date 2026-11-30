from __future__ import annotations

import hashlib
import hmac
import os
from fastapi import HTTPException, Request


def get_admin_api_key() -> str:
    return os.environ.get("ADMIN_API_KEY", "").strip()


def derive_session_token(admin_key: str) -> str:
    """Derive a non-reversible session token from ADMIN_API_KEY so the raw key is never stored in cookies."""
    return hmac.new(admin_key.encode("utf-8"), b"sync_guard_session_v1", hashlib.sha256).hexdigest()


def is_demo_mode_enabled() -> bool:
    raw = os.environ.get("ENABLE_DEMO_MODE")
    if raw is not None:
        return raw.strip().lower() in ("1", "true", "yes")
    return not bool(get_admin_api_key())


def require_admin(request: Request) -> None:
    """Enforce admin auth on /api/* whenever ADMIN_API_KEY is configured."""
    expected = get_admin_api_key()
    if not expected:
        return

    provided = request.headers.get("x-admin-key", "").strip()
    if not provided:
        auth = request.headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    if provided and hmac.compare_digest(expected, provided):
        return

    cookie = request.cookies.get("sg_admin_session", "").strip()
    if cookie and hmac.compare_digest(derive_session_token(expected), cookie):
        return

    raise HTTPException(
        status_code=401,
        detail="Admin authentication required (provide X-Admin-Key header or sign in).",
    )
