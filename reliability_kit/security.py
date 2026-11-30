from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import socket
import time
from urllib.parse import urlparse


def sign_payload(raw_body: bytes, secret: str) -> str:
    """Compute hex HMAC-SHA256 signature (`sha256=<hex>`)."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def sign_stripe_payload(raw_body: bytes, secret: str, timestamp: int | None = None) -> str:
    """Compute Stripe-Signature header (`t=<ts>,v1=<hex>`)."""
    ts = int(timestamp if timestamp is not None else time.time())
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def sign_hubspot_v3_payload(
    method: str,
    full_uri: str,
    raw_body: bytes,
    secret: str,
    timestamp_ms: int | None = None,
) -> tuple[str, str]:
    """Compute HubSpot v3 signature (Base64 HMAC-SHA256) and timestamp header."""
    ts = str(int(timestamp_ms if timestamp_ms is not None else time.time() * 1000))
    source = f"{method.upper()}{full_uri}".encode("utf-8") + raw_body + ts.encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), source, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8"), ts


def verify_signature(
    raw_body: bytes,
    signature_header: str | None,
    secret: str | None,
    *,
    source_type: str = "generic",
    headers: dict[str, str] | None = None,
    method: str = "POST",
    full_uri: str = "",
    tolerance_seconds: int = 300,
) -> tuple[bool, str]:
    """Verify webhook signature natively for Stripe, HubSpot v3, or generic HMAC-SHA256."""
    if not secret:
        return True, "verification_disabled"

    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    now = time.time()

    # 1. Native Stripe-Signature: t=123456,v1=abcdef...
    if source_type == "stripe_webhook" or "stripe-signature" in hdrs:
        stripe_hdr = hdrs.get("stripe-signature") or signature_header
        if not stripe_hdr:
            return False, "missing_stripe_signature"
        parts: dict[str, list[str]] = {}
        for item in stripe_hdr.split(","):
            if "=" in item:
                k, v = item.split("=", 1)
                parts.setdefault(k.strip(), []).append(v.strip())
        ts_list = parts.get("t", [])
        v1_list = parts.get("v1", [])
        if not ts_list or not v1_list or not ts_list[0].isdigit():
            return False, "malformed_stripe_signature"
        ts_int = int(ts_list[0])
        if abs(now - ts_int) > tolerance_seconds:
            return False, "stripe_timestamp_expired"
        signed_payload = f"{ts_int}.".encode("utf-8") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, cand) for cand in v1_list):
            return True, "stripe_v1_verified"
        return False, "stripe_signature_mismatch"

    # 2. Native HubSpot v3: X-HubSpot-Signature-v3 + X-HubSpot-Request-Timestamp
    if source_type == "hubspot_webhook" or "x-hubspot-signature-v3" in hdrs:
        hs_sig = hdrs.get("x-hubspot-signature-v3")
        hs_ts = hdrs.get("x-hubspot-request-timestamp")
        if hs_sig and hs_ts:
            if not hs_ts.isdigit() or abs(now - int(hs_ts) / 1000.0) > tolerance_seconds:
                return False, "hubspot_timestamp_expired"
            source = f"{method.upper()}{full_uri}".encode("utf-8") + raw_body + hs_ts.encode("utf-8")
            expected = base64.b64encode(
                hmac.new(secret.encode("utf-8"), source, hashlib.sha256).digest()
            ).decode("utf-8")
            if hmac.compare_digest(expected, hs_sig.strip()):
                return True, "hubspot_v3_verified"
            return False, "hubspot_signature_mismatch"
        # Fall through to generic HMAC if caller used X-Webhook-Signature

    # 3. Generic HMAC-SHA256 (X-Webhook-Signature: sha256=<hex>)
    sig = signature_header or hdrs.get("x-webhook-signature")
    if not sig:
        return False, "missing_signature_header"
    expected = sign_payload(raw_body, secret)
    provided = sig.strip()
    if not provided.startswith("sha256="):
        provided = f"sha256={provided}"
    if hmac.compare_digest(expected, provided):
        return True, "hmac_sha256_verified"
    return False, "signature_mismatch"


def validate_outbound_url(url: str, *, allow_internal_sink: bool = False) -> tuple[bool, str]:
    """Validate destination/alert/LLM URLs and block SSRF to private/loopback/metadata IPs."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False, "URL cannot be empty"

    if cleaned.startswith("internal://"):
        if allow_internal_sink and cleaned in (
            "internal://sink/ok",
            "internal://sink/rate_limit_429",
            "internal://sink/outage_503",
        ):
            return True, "internal_sink"
        return False, "Internal sink URL is not allowed here"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "URL must use http:// or https:// with a valid hostname"

    allow_private = os.environ.get("ALLOW_PRIVATE_DESTINATIONS", "false").lower() in ("1", "true", "yes")
    if allow_private:
        return True, "private_allowed_by_env"

    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "metadata.google.internal"):
        return False, f"Blocked private/loopback host '{host}' (set ALLOW_PRIVATE_DESTINATIONS=true to allow local networks)"

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj):
            return False, f"Blocked non-public IP address '{host}'"
        return True, "public_ip_ok"
    except ValueError:
        pass

    # Best-effort DNS resolution check (if resolvable locally, reject private/metadata IPs)
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            ip_obj = ipaddress.ip_address(addr)
            if _is_disallowed_ip(ip_obj):
                return False, f"Hostname '{host}' resolves to non-public IP '{addr}'"
    except OSError:
        # Unresolvable external host in offline test environments is allowed at config time
        pass

    return True, "url_ok"


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )
