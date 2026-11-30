from __future__ import annotations

from fastapi import FastAPI, Header
from pydantic import BaseModel

from reliability_kit.idempotency import (
    TTLIdempotencyStore,
    build_contact_fingerprint,
    normalize_email,
    normalize_phone_e164,
)
from reliability_kit.llm_guard import (
    LeadExtraction,
    deterministic_lead_fallback,
    parse_structured_output,
)

app = FastAPI(title="Python API & Agent Reliability Kit", version="0.1.0")
idempotency_store = TTLIdempotencyStore(ttl_seconds=3600)


class LeadWebhookPayload(BaseModel):
    email: str
    phone: str = ""
    message: str
    mock_llm_raw: str | None = None


@app.post("/webhooks/lead")
async def ingest_lead(
    payload: LeadWebhookPayload,
    x_idempotency_key: str | None = Header(default=None),
) -> dict:
    fingerprint = build_contact_fingerprint(payload.email, payload.phone)
    dedupe_key = x_idempotency_key or fingerprint

    cached = idempotency_store.get(dedupe_key)
    if cached is not None:
        return {"status": "duplicate_ignored", "dedupe_key": dedupe_key, "data": cached}

    if payload.mock_llm_raw is not None:
        extraction = parse_structured_output(
            payload.mock_llm_raw,
            LeadExtraction,
            fallback_fn=lambda: deterministic_lead_fallback(payload.message),
        )
    else:
        extraction = deterministic_lead_fallback(payload.message)

    record = {
        "email": normalize_email(payload.email),
        "phone_e164": normalize_phone_e164(payload.phone),
        "fingerprint": fingerprint,
        "extraction": extraction.model_dump(),
    }
    idempotency_store.set(dedupe_key, record)
    return {"status": "processed", "dedupe_key": dedupe_key, "data": record}
