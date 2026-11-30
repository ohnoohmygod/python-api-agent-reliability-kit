from __future__ import annotations

import hashlib
import hmac


def sign_payload(raw_body: bytes, secret: str) -> str:
    """Compute hex HMAC-SHA256 signature matching Stripe/HubSpot/n8n webhook patterns."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(raw_body: bytes, signature_header: str | None, secret: str | None) -> tuple[bool, str]:
    """Verify webhook HMAC-SHA256 signature in constant time.

    Returns (is_valid, detail). When no secret is configured, verification is skipped safely.
    """
    if not secret:
        return True, "verification_disabled"
    if not signature_header:
        return False, "missing_signature_header"
    expected = sign_payload(raw_body, secret)
    provided = signature_header.strip()
    if not provided.startswith("sha256="):
        provided = f"sha256={provided}"
    if hmac.compare_digest(expected, provided):
        return True, "hmac_sha256_verified"
    return False, "signature_mismatch"
