from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass
from typing import Dict


def normalize_email(email: str) -> str:
    return email.strip().lower()


def normalize_phone_e164(phone: str, default_country_code: str = "+1") -> str:
    digits = re.sub(r"\D+", "", phone or "")
    if not digits:
        return ""
    if phone.strip().startswith("+"):
        return f"+{digits}"
    if len(digits) == 10:
        return f"{default_country_code}{digits}"
    return f"+{digits}"


def build_contact_fingerprint(email: str, phone: str) -> str:
    canonical = f"{normalize_email(email)}|{normalize_phone_e164(phone)}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class _Entry:
    expires_at: float
    result: dict


class TTLIdempotencyStore:
    """In-memory TTL idempotency store (drop-in interface for Redis SET NX EX)."""

    def __init__(self, ttl_seconds: int = 3600) -> None:
        self.ttl_seconds = ttl_seconds
        self._store: Dict[str, _Entry] = {}

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, v in self._store.items() if v.expires_at <= now]
        for k in expired:
            del self._store[k]

    def get(self, key: str) -> dict | None:
        now = time.monotonic()
        self._evict_expired(now)
        entry = self._store.get(key)
        return entry.result if entry else None

    def set(self, key: str, result: dict) -> None:
        now = time.monotonic()
        self._evict_expired(now)
        self._store[key] = _Entry(expires_at=now + self.ttl_seconds, result=result)
