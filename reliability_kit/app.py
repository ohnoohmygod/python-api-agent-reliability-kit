from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from reliability_kit.idempotency import (
    build_contact_fingerprint,
    normalize_email,
    normalize_phone_e164,
)
from reliability_kit.llm_guard import (
    LeadExtraction,
    LoopBudgetExceededError,
    StepCircuitBreaker,
    deterministic_lead_fallback,
    parse_structured_output,
)
from reliability_kit.retry import RetryExhaustedError, request_with_backoff
from reliability_kit.security import verify_signature
from reliability_kit.storage import SQLiteReliabilityStore

STATIC_DIR = Path(__file__).parent / "static"
DB_PATH = os.environ.get("RELIABILITY_DB_PATH", str(Path(__file__).parent.parent / "reliability_events.db"))
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "")

app = FastAPI(
    title="Python API & Agent Reliability Kit",
    version="0.2.0",
    description="Production reliability primitives (idempotency, 429/5xx backoff, LLM schema guardrails, circuit breaker & DLQ) with live observability UI.",
)

store = SQLiteReliabilityStore(db_path=DB_PATH, ttl_seconds=3600)
# Backwards-compatible alias for existing tests
idempotency_store = store


class LeadWebhookPayload(BaseModel):
    email: str
    phone: str = ""
    message: str
    source: str = Field(default="hubspot_webhook")
    mock_llm_raw: str | None = None
    simulate_upstream: Literal["ok", "rate_limit_429", "outage_503", "agent_loop"] = "ok"
    max_agent_steps: int = Field(default=4, ge=1, le=20)


async def _simulate_crm_sync(mode: str, max_attempts: int = 3) -> tuple[bool, int, str]:
    """Run CRM sync through request_with_backoff with deterministic fault modes."""
    attempt_counter = 0

    async def send_fn() -> httpx.Response:
        nonlocal attempt_counter
        attempt_counter += 1
        req = httpx.Request("POST", "https://api.crm.internal/v3/contacts/upsert")
        if mode == "rate_limit_429" and attempt_counter < 3:
            return httpx.Response(429, headers={"Retry-After": "0.02"}, request=req)
        if mode == "outage_503":
            return httpx.Response(503, text="Upstream CRM unavailable", request=req)
        return httpx.Response(200, json={"crm_id": f"crm_{attempt_counter:04d}", "synced": True}, request=req)

    try:
        resp = await request_with_backoff(
            send_fn,
            max_attempts=max_attempts,
            base_delay=0.01,
            max_delay=0.05,
        )
        return True, max(0, attempt_counter - 1), f"HTTP {resp.status_code} ({attempt_counter} attempt{'s' if attempt_counter > 1 else ''})"
    except RetryExhaustedError as exc:
        return False, max(0, attempt_counter - 1), str(exc)


async def _execute_lead_pipeline(
    payload: LeadWebhookPayload,
    *,
    dedupe_key_header: str | None,
    signature_header: str | None,
    raw_body: bytes,
    secret_override: str | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    steps: list[dict[str, Any]] = []

    def add_step(name: str, status: str, duration_ms: float, detail: str) -> None:
        steps.append(
            {
                "name": name,
                "status": status,
                "duration_ms": round(duration_ms, 2),
                "detail": detail,
            }
        )

    # 1. HMAC Signature Verification
    s0 = time.perf_counter()
    active_secret = secret_override if secret_override is not None else WEBHOOK_SECRET
    sig_ok, sig_detail = verify_signature(raw_body, signature_header, active_secret)
    add_step(
        "HMAC Signature Verify",
        "ok" if sig_ok else "error",
        (time.perf_counter() - s0) * 1000,
        sig_detail,
    )
    if not sig_ok:
        total_ms = (time.perf_counter() - t0) * 1000
        store.record_trace(
            source=payload.source,
            dedupe_key=dedupe_key_header or "unverified",
            email=normalize_email(payload.email),
            phone_e164=normalize_phone_e164(payload.phone),
            status="rejected_auth",
            latency_ms=total_ms,
            retry_attempts=0,
            used_fallback=False,
            signature_status=sig_detail,
            steps=steps,
            payload=payload.model_dump(),
            result={"error": sig_detail},
            error_message="Invalid webhook HMAC-SHA256 signature",
        )
        raise HTTPException(status_code=401, detail=f"Webhook signature rejected: {sig_detail}")

    # 2. Contact Normalization & Idempotency Check
    s1 = time.perf_counter()
    norm_email = normalize_email(payload.email)
    norm_phone = normalize_phone_e164(payload.phone)
    fingerprint = build_contact_fingerprint(payload.email, payload.phone)
    dedupe_key = dedupe_key_header or fingerprint
    cached = store.get_idempotency(dedupe_key)
    add_step(
        "Normalize & Dedupe",
        "skipped" if cached is not None else "ok",
        (time.perf_counter() - s1) * 1000,
        f"key={dedupe_key} · hit={'true' if cached else 'false'}",
    )

    if cached is not None:
        total_ms = (time.perf_counter() - t0) * 1000
        response = {
            "status": "duplicate_ignored",
            "dedupe_key": dedupe_key,
            "data": cached,
        }
        trace_id = store.record_trace(
            source=payload.source,
            dedupe_key=dedupe_key,
            email=norm_email,
            phone_e164=norm_phone,
            status="duplicate_ignored",
            latency_ms=total_ms,
            retry_attempts=0,
            used_fallback=False,
            signature_status=sig_detail,
            steps=steps,
            payload=payload.model_dump(),
            result=response,
        )
        response["trace_id"] = trace_id
        return response

    # 3. Agent Loop Circuit Breaker Guard
    s2 = time.perf_counter()
    breaker = StepCircuitBreaker(max_steps=payload.max_agent_steps)
    try:
        planned_steps = (
            ["fetch_context", "extract_json", "validate_schema", "retry_tool", "retry_tool_2"]
            if payload.simulate_upstream == "agent_loop"
            else ["fetch_context", "extract_json", "validate_schema"]
        )
        for step_name in planned_steps:
            breaker.tick(step_name)
        add_step(
            "Agent Loop Guard",
            "ok",
            (time.perf_counter() - s2) * 1000,
            f"steps={breaker.steps}/{breaker.max_steps}",
        )
    except LoopBudgetExceededError as exc:
        add_step("Agent Loop Guard", "error", (time.perf_counter() - s2) * 1000, str(exc))
        total_ms = (time.perf_counter() - t0) * 1000
        result = {"status": "circuit_tripped", "dedupe_key": dedupe_key, "error": str(exc)}
        trace_id = store.record_trace(
            source=payload.source,
            dedupe_key=dedupe_key,
            email=norm_email,
            phone_e164=norm_phone,
            status="circuit_tripped",
            latency_ms=total_ms,
            retry_attempts=0,
            used_fallback=False,
            signature_status=sig_detail,
            steps=steps,
            payload=payload.model_dump(),
            result=result,
            error_message=str(exc),
        )
        dlq_id = store.enqueue_dlq(
            trace_id=trace_id,
            source=payload.source,
            reason=str(exc),
            payload=payload.model_dump(),
            attempts=breaker.steps,
        )
        result["trace_id"] = trace_id
        result["dlq_id"] = dlq_id
        return result

    # 4. LLM Structured Output Guardrail + Deterministic Fallback
    s3 = time.perf_counter()
    if payload.mock_llm_raw is not None:
        extraction = parse_structured_output(
            payload.mock_llm_raw,
            LeadExtraction,
            fallback_fn=lambda: deterministic_lead_fallback(payload.message),
        )
    else:
        extraction = deterministic_lead_fallback(payload.message)
    add_step(
        "LLM Schema Guard",
        "warn" if extraction.used_fallback else "ok",
        (time.perf_counter() - s3) * 1000,
        f"intent={extraction.intent} · urgency={extraction.urgency} · fallback={extraction.used_fallback}",
    )

    # 5. Upstream CRM Sync with 429/5xx Backoff
    s4 = time.perf_counter()
    sync_ok, retries, sync_detail = await _simulate_crm_sync(payload.simulate_upstream)
    add_step(
        "CRM Sync (Backoff)",
        "ok" if sync_ok else "error",
        (time.perf_counter() - s4) * 1000,
        sync_detail,
    )

    record = {
        "email": norm_email,
        "phone_e164": norm_phone,
        "fingerprint": fingerprint,
        "extraction": extraction.model_dump(),
        "crm_sync": sync_detail,
    }

    total_ms = (time.perf_counter() - t0) * 1000
    if not sync_ok:
        result = {
            "status": "dlq",
            "dedupe_key": dedupe_key,
            "error": sync_detail,
            "data": record,
        }
        trace_id = store.record_trace(
            source=payload.source,
            dedupe_key=dedupe_key,
            email=norm_email,
            phone_e164=norm_phone,
            status="dlq",
            latency_ms=total_ms,
            retry_attempts=retries,
            used_fallback=extraction.used_fallback,
            signature_status=sig_detail,
            steps=steps,
            payload=payload.model_dump(),
            result=result,
            error_message=sync_detail,
        )
        dlq_id = store.enqueue_dlq(
            trace_id=trace_id,
            source=payload.source,
            reason=sync_detail,
            payload=payload.model_dump(),
            attempts=retries + 1,
        )
        result["trace_id"] = trace_id
        result["dlq_id"] = dlq_id
        return result

    store.set_idempotency(dedupe_key, fingerprint, record)
    trace_status = "fallback_used" if (payload.mock_llm_raw is not None and extraction.used_fallback) else "processed"
    response = {
        "status": "processed",
        "dedupe_key": dedupe_key,
        "data": record,
    }
    trace_id = store.record_trace(
        source=payload.source,
        dedupe_key=dedupe_key,
        email=norm_email,
        phone_e164=norm_phone,
        status=trace_status,
        latency_ms=total_ms,
        retry_attempts=retries,
        used_fallback=extraction.used_fallback,
        signature_status=sig_detail,
        steps=steps,
        payload=payload.model_dump(),
        result=response,
    )
    response["trace_id"] = trace_id
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "storage": "sqlite_wal" if store.db_path != ":memory:" else "sqlite_memory",
        "metrics": store.get_metrics(),
    }


@app.post("/webhooks/lead")
async def ingest_lead(
    request: Request,
    payload: LeadWebhookPayload,
    x_idempotency_key: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    raw_body = await request.body()
    return await _execute_lead_pipeline(
        payload,
        dedupe_key_header=x_idempotency_key,
        signature_header=x_webhook_signature,
        raw_body=raw_body,
    )


@app.get("/api/metrics")
async def api_metrics() -> dict[str, Any]:
    return store.get_metrics()


@app.get("/api/traces")
async def api_traces(limit: int = 50, status: str = "all") -> dict[str, Any]:
    return {"traces": store.list_traces(limit=limit, status=status)}


@app.get("/api/dlq")
async def api_dlq() -> dict[str, Any]:
    return {"items": store.list_dlq()}


@app.post("/api/dlq/{dlq_id}/replay")
async def api_replay_dlq(dlq_id: str) -> dict[str, Any]:
    item = store.get_dlq_item(dlq_id)
    if not item:
        raise HTTPException(status_code=404, detail="DLQ item not found")
    replay_payload = LeadWebhookPayload(**{**item["payload"], "simulate_upstream": "ok"})
    res = await _execute_lead_pipeline(
        replay_payload,
        dedupe_key_header=f"replay_{dlq_id}",
        signature_header=None,
        raw_body=b"{}",
        secret_override="",
    )
    store.mark_dlq_replayed(dlq_id)
    return {"replayed": True, "dlq_id": dlq_id, "result": res}


@app.post("/api/demo/seed")
async def api_seed_demo() -> dict[str, Any]:
    """Populate realistic production-like webhook & agent scenarios for quick inspection."""
    scenarios = [
        (
            "evt_hs_9012",
            LeadWebhookPayload(
                email="Sarah.Chen@AcmeOps.io",
                phone="(415) 890-2311",
                source="hubspot_webhook",
                message="Need HubSpot -> Slack webhook sync fixed ASAP, hitting duplicate rows. Budget $250",
                mock_llm_raw='```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 250}\n```',
                simulate_upstream="ok",
            ),
        ),
        (
            "evt_hs_9012",
            LeadWebhookPayload(
                email="sarah.chen@acmeops.io ",
                phone="+14158902311",
                source="hubspot_webhook",
                message="Need HubSpot -> Slack webhook sync fixed ASAP, hitting duplicate rows. Budget $250",
                mock_llm_raw='```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 250}\n```',
                simulate_upstream="ok",
            ),
        ),
        (
            "evt_n8n_4408",
            LeadWebhookPayload(
                email="marcus@northstar-saas.com",
                phone="(646) 555-0182",
                source="n8n_workflow",
                message="Urgent: Claude extraction node throws JSONDecodeError on long PDFs, $200 fixed",
                mock_llm_raw="Sure! Here is my analysis: the user seems frustrated and wants a fix...",
                simulate_upstream="ok",
            ),
        ),
        (
            "evt_stripe_7721",
            LeadWebhookPayload(
                email="ops@veridianlabs.co",
                phone="+1-312-555-0144",
                source="stripe_webhook",
                message="Our Python FastAPI billing sync hits 429 rate limits every hour, budget $300",
                mock_llm_raw='{"intent": "bug_fix", "urgency": "high", "estimated_budget_usd": 300}',
                simulate_upstream="rate_limit_429",
            ),
        ),
        (
            "evt_agent_3319",
            LeadWebhookPayload(
                email="dev@foundryai.dev",
                phone="(206) 555-0194",
                source="langgraph_worker",
                message="LangGraph tool node stuck in infinite retry loop burning Claude tokens",
                simulate_upstream="agent_loop",
                max_agent_steps=4,
            ),
        ),
        (
            "evt_crm_5580",
            LeadWebhookPayload(
                email="elena@harborhealth.org",
                phone="(617) 555-0177",
                source="pipedrive_webhook",
                message="Pipedrive webhook drops leads whenever upstream returns 503 during peak hours ($180)",
                mock_llm_raw='{"intent": "integration", "urgency": "normal", "estimated_budget_usd": 180}',
                simulate_upstream="outage_503",
            ),
        ),
    ]
    results = []
    for key, pl in scenarios:
        res = await _execute_lead_pipeline(
            pl,
            dedupe_key_header=key,
            signature_header=None,
            raw_body=b"{}",
            secret_override="",
        )
        results.append(res["status"])
    return {"seeded": len(results), "statuses": results}


@app.post("/api/demo/reset")
async def api_reset_demo() -> dict[str, Any]:
    store.clear()
    return {"reset": True}
