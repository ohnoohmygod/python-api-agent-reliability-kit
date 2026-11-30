from __future__ import annotations

import hmac
import os
from fastapi import HTTPException, Request


def get_admin_api_key() -> str:
    return os.environ.get("ADMIN_API_KEY", "").strip()


def is_demo_mode_enabled() -> bool:
    raw = os.environ.get("ENABLE_DEMO_MODE")
    if raw is not None:
        return raw.strip().lower() in ("1", "true", "yes")
    # Safe default: demo mode enabled ONLY in local mode (when ADMIN_API_KEY is unset)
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
    if not provided:
        provided = request.cookies.get("sg_admin_session", "").strip()

    if not provided or not hmac.compare_digest(expected, provided):
        raise HTTPException(
            status_code=401,
            detail="Admin authentication required (provide X-Admin-Key header or sign in).",
        )
