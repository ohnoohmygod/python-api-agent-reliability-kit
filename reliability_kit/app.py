from __future__ import annotations

import csv
import io
import os
import re
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from reliability_kit.alerts import send_failure_alert
from reliability_kit.forwarder import forward_to_destination
from reliability_kit.idempotency import (
    build_contact_fingerprint,
    normalize_email,
    normalize_phone_e164,
)
from reliability_kit.llm_client import extract_lead_structured, test_llm_connection
from reliability_kit.llm_guard import LoopBudgetExceededError, StepCircuitBreaker
from reliability_kit.security import verify_signature
from reliability_kit.storage import SQLiteReliabilityStore

STATIC_DIR = Path(__file__).parent / "static"
DB_PATH = os.environ.get("RELIABILITY_DB_PATH", str(Path(__file__).parent.parent / "data" / "reliability_events.db"))
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "")

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,48}$")

app = FastAPI(
    title="Python API & Agent Reliability Kit",
    version="0.3.0",
    description="Self-hosted Webhook & AI Automation Reliability Gateway with multi-route HTTP forwarding, HMAC-SHA256 verification, SQLite WAL idempotency, LLM structured guardrails, and DLQ replay.",
)

store = SQLiteReliabilityStore(db_path=DB_PATH, ttl_seconds=3600)
idempotency_store = store


class LeadWebhookPayload(BaseModel):
    email: str = ""
    phone: str = ""
    message: str = ""
    source: str | None = None
    mock_llm_raw: str | None = None
    simulate_upstream: Literal["ok", "rate_limit_429", "outage_503", "agent_loop"] | None = None
    max_agent_steps: int = Field(default=4, ge=1, le=20)
    extra: dict[str, Any] = Field(default_factory=dict)


class RouteUpsertRequest(BaseModel):
    slug: str
    name: str
    source_type: str = "generic"
    destination_url: str
    auth_header: str = ""
    signing_secret: str = ""
    idempotency_ttl: int = Field(default=3600, ge=10, le=604800)
    max_retries: int = Field(default=3, ge=1, le=10)
    enable_llm_extract: bool = True
    enabled: bool = True


class SettingsUpdateRequest(BaseModel):
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: str | None = None
    llm_timeout_seconds: str | None = None
    alert_webhook_url: str | None = None
    default_max_retries: str | None = None
    default_ttl_seconds: str | None = None


class ReplayOverrideRequest(BaseModel):
    payload: dict[str, Any] | None = None


async def _execute_route_pipeline(
    route: dict[str, Any],
    payload: LeadWebhookPayload,
    *,
    dedupe_key_header: str | None,
    signature_header: str | None,
    raw_body: bytes,
    secret_override: str | None = None,
    force_live_ok: bool = False,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    steps: list[dict[str, Any]] = []
    source_name = payload.source or route["source_type"]
    route_slug = route["slug"]

    def add_step(name: str, status: str, duration_ms: float, detail: str) -> None:
        steps.append(
            {
                "name": name,
                "status": status,
                "duration_ms": round(duration_ms, 2),
                "detail": detail,
            }
        )

    # 1. HMAC Signature Verification (per-route secret or global env fallback)
    s0 = time.perf_counter()
    active_secret = (
        secret_override
        if secret_override is not None
        else (route["signing_secret"] or WEBHOOK_SECRET)
    )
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
            route_slug=route_slug,
            source=source_name,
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

    # 2. Contact Normalization & Persistent Idempotency Check
    s1 = time.perf_counter()
    norm_email = normalize_email(payload.email)
    norm_phone = normalize_phone_e164(payload.phone)
    fingerprint = build_contact_fingerprint(payload.email or payload.message, payload.phone)
    dedupe_key = dedupe_key_header or f"{route_slug}:{fingerprint}"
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
            "route": route_slug,
            "dedupe_key": dedupe_key,
            "data": cached,
        }
        trace_id = store.record_trace(
            route_slug=route_slug,
            source=source_name,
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
        result = {"status": "circuit_tripped", "route": route_slug, "dedupe_key": dedupe_key, "error": str(exc)}
        trace_id = store.record_trace(
            route_slug=route_slug,
            source=source_name,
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
            route_slug=route_slug,
            source=source_name,
            reason=str(exc),
            payload=payload.model_dump(),
            attempts=breaker.steps,
        )
        alert_url = store.get_settings().get("alert_webhook_url", "")
        if alert_url:
            await send_failure_alert(
                alert_url,
                title="Automation Loop Paused",
                route_slug=route_slug,
                customer_email=norm_email,
                reason=str(exc),
                dlq_id=dlq_id,
            )
        result["trace_id"] = trace_id
        result["dlq_id"] = dlq_id
        return result

    # 4. LLM Structured Output Guardrail (Real OpenAI-compatible client or deterministic fallback)
    s3 = time.perf_counter()
    used_fallback = False
    extraction_dict: dict[str, Any] | None = None
    if route["enable_llm_extract"]:
        settings = store.get_settings()
        llm_res = await extract_lead_structured(
            payload.message,
            base_url=settings.get("llm_base_url", ""),
            api_key=settings.get("llm_api_key", ""),
            model=settings.get("llm_model", "gpt-4o-mini"),
            timeout_seconds=float(settings.get("llm_timeout_seconds", "10") or 10),
            mock_llm_raw=payload.mock_llm_raw,
        )
        extraction_dict = llm_res.extraction.model_dump()
        used_fallback = llm_res.extraction.used_fallback
        step_status = "warn" if (used_fallback and (payload.mock_llm_raw is not None or bool(settings.get("llm_api_key")))) else "ok"
        add_step(
            "LLM Schema Guard",
            step_status,
            (time.perf_counter() - s3) * 1000,
            llm_res.detail,
        )
    else:
        add_step(
            "LLM Schema Guard",
            "skipped",
            (time.perf_counter() - s3) * 1000,
            "disabled on route",
        )

    outbound_record: dict[str, Any] = {
        "route": route_slug,
        "source": source_name,
        "email": norm_email,
        "phone_e164": norm_phone,
        "fingerprint": fingerprint,
        "message": payload.message,
        "extraction": extraction_dict,
        "extra": payload.extra,
    }

    # 5. Real Upstream HTTP(S) Forwarding with 429/5xx Backoff
    s4 = time.perf_counter()
    dest_url = "internal://sink/ok" if force_live_ok and route["destination_url"].startswith("internal://") else route["destination_url"]
    sim_override = None if force_live_ok else payload.simulate_upstream
    fwd = await forward_to_destination(
        dest_url,
        outbound_record,
        auth_header=route["auth_header"],
        max_attempts=route["max_retries"],
        simulate_override=sim_override,
    )
    add_step(
        "CRM Sync (Backoff)",
        "ok" if fwd.ok else "error",
        (time.perf_counter() - s4) * 1000,
        fwd.detail,
    )
    outbound_record["delivery"] = fwd.detail

    total_ms = (time.perf_counter() - t0) * 1000
    if not fwd.ok:
        result = {
            "status": "dlq",
            "route": route_slug,
            "dedupe_key": dedupe_key,
            "error": fwd.detail,
            "data": outbound_record,
        }
        trace_id = store.record_trace(
            route_slug=route_slug,
            source=source_name,
            dedupe_key=dedupe_key,
            email=norm_email,
            phone_e164=norm_phone,
            status="dlq",
            latency_ms=total_ms,
            retry_attempts=fwd.retries,
            used_fallback=used_fallback,
            signature_status=sig_detail,
            steps=steps,
            payload=payload.model_dump(),
            result=result,
            error_message=fwd.detail,
        )
        dlq_id = store.enqueue_dlq(
            trace_id=trace_id,
            route_slug=route_slug,
            source=source_name,
            reason=fwd.detail,
            payload=payload.model_dump(),
            attempts=fwd.retries + 1,
        )
        alert_url = store.get_settings().get("alert_webhook_url", "")
        if alert_url:
            await send_failure_alert(
                alert_url,
                title="Delivery Saved for Retry",
                route_slug=route_slug,
                customer_email=norm_email,
                reason=fwd.detail,
                dlq_id=dlq_id,
            )
        result["trace_id"] = trace_id
        result["dlq_id"] = dlq_id
        return result

    store.set_idempotency(dedupe_key, fingerprint, outbound_record, ttl_seconds=route["idempotency_ttl"])
    trace_status = "fallback_used" if (used_fallback and payload.mock_llm_raw is not None) else "processed"
    response = {
        "status": "processed",
        "route": route_slug,
        "dedupe_key": dedupe_key,
        "data": outbound_record,
    }
    trace_id = store.record_trace(
        route_slug=route_slug,
        source=source_name,
        dedupe_key=dedupe_key,
        email=norm_email,
        phone_e164=norm_phone,
        status=trace_status,
        latency_ms=total_ms,
        retry_attempts=fwd.retries,
        used_fallback=used_fallback,
        signature_status=sig_detail,
        steps=steps,
        payload=payload.model_dump(),
        result=response,
    )
    response["trace_id"] = trace_id
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "version": app.version,
        "storage": "sqlite_wal" if store.db_path != ":memory:" else "sqlite_memory",
        "metrics": store.get_metrics(),
    }


@app.post("/ingest/{route_slug}")
async def ingest_by_route(
    route_slug: str,
    request: Request,
    payload: LeadWebhookPayload,
    x_idempotency_key: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    route = store.get_route(route_slug)
    if not route:
        raise HTTPException(status_code=404, detail=f"Route '{route_slug}' not found")
    if not route["enabled"]:
        raise HTTPException(status_code=403, detail=f"Route '{route_slug}' is disabled")
    raw_body = await request.body()
    return await _execute_route_pipeline(
        route,
        payload,
        dedupe_key_header=x_idempotency_key,
        signature_header=x_webhook_signature,
        raw_body=raw_body,
    )


@app.post("/webhooks/lead")
async def ingest_lead_legacy(
    request: Request,
    payload: LeadWebhookPayload,
    x_idempotency_key: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    route = store.get_route("hubspot-leads") or store.list_routes()[0]
    raw_body = await request.body()
    return await _execute_route_pipeline(
        route,
        payload,
        dedupe_key_header=x_idempotency_key,
        signature_header=x_webhook_signature,
        raw_body=raw_body,
    )


# --- Routes CRUD ---
@app.get("/api/routes")
async def api_list_routes() -> dict[str, Any]:
    return {"routes": store.list_routes()}


@app.post("/api/routes")
async def api_upsert_route(req: RouteUpsertRequest) -> dict[str, Any]:
    slug = req.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(status_code=400, detail="Route slug must be 2-49 lowercase alphanumeric/hyphen characters")
    if not (req.destination_url.startswith("http://") or req.destination_url.startswith("https://") or req.destination_url.startswith("internal://")):
        raise HTTPException(status_code=400, detail="Destination URL must start with http://, https://, or internal://")
    saved = store.upsert_route(req.model_dump())
    return {"route": saved}


@app.post("/api/routes/generate-secret")
async def api_generate_secret() -> dict[str, str]:
    return {"secret": store.generate_secret()}


@app.delete("/api/routes/{slug}")
async def api_delete_route(slug: str) -> dict[str, Any]:
    routes = store.list_routes()
    if len(routes) <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last remaining route")
    if not store.delete_route(slug):
        raise HTTPException(status_code=404, detail="Route not found")
    return {"deleted": True, "slug": slug}


# --- Settings ---
@app.get("/api/settings")
async def api_get_settings() -> dict[str, Any]:
    s = store.get_settings()
    key = s.get("llm_api_key", "")
    masked = f"{key[:5]}…{key[-4:]}" if len(key) > 10 else ("••••••" if key else "")
    return {
        "settings": {
            "llm_base_url": s["llm_base_url"],
            "llm_model": s["llm_model"],
            "llm_api_key_masked": masked,
            "has_llm_api_key": bool(key),
            "llm_timeout_seconds": s["llm_timeout_seconds"],
            "alert_webhook_url": s.get("alert_webhook_url", ""),
            "default_max_retries": s["default_max_retries"],
            "default_ttl_seconds": s["default_ttl_seconds"],
        }
    }


@app.put("/api/settings")
async def api_update_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
    updates = {k: v for k, v in req.model_dump().items() if v is not None}
    if updates.get("llm_api_key") == "__KEEP__":
        updates.pop("llm_api_key", None)
    store.update_settings(updates)
    return await api_get_settings()


@app.post("/api/settings/test-llm")
async def api_test_llm() -> dict[str, Any]:
    s = store.get_settings()
    ok, msg = await test_llm_connection(
        base_url=s.get("llm_base_url", ""),
        api_key=s.get("llm_api_key", ""),
        model=s.get("llm_model", "models/gemini-flash-lite-latest"),
    )
    return {"ok": ok, "message": msg}


@app.post("/api/settings/test-alert")
async def api_test_alert() -> dict[str, Any]:
    s = store.get_settings()
    url = s.get("alert_webhook_url", "")
    if not url:
        return {"ok": False, "message": "Please save a Slack, Feishu, or Webhook alert URL first."}
    ok, msg = await send_failure_alert(
        url,
        title="Test Alert from Sync Guard",
        route_slug="hubspot-leads",
        customer_email="test@example.com",
        reason="This is a test notification confirming your alert channel works.",
        dlq_id="dlq_test_0001",
    )
    return {"ok": ok, "message": msg}


# --- Metrics & Traces ---
@app.get("/api/metrics")
async def api_metrics() -> dict[str, Any]:
    return store.get_metrics()


@app.get("/api/traces")
async def api_traces(limit: int = 100, status: str = "all", route_slug: str = "all") -> dict[str, Any]:
    return {"traces": store.list_traces(limit=limit, status=status, route_slug=route_slug)}


@app.get("/api/traces/export")
async def api_export_traces(format: Literal["json", "csv"] = "json", route_slug: str = "all"):
    traces = store.list_traces(limit=500, route_slug=route_slug)
    if format == "json":
        return JSONResponse(
            content={"exported_count": len(traces), "traces": traces},
            headers={"Content-Disposition": "attachment; filename=reliability-traces.json"},
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["trace_id", "received_at", "route_slug", "source", "email", "phone_e164", "status", "retries", "latency_ms", "dedupe_key"])
    for t in traces:
        writer.writerow([
            t["trace_id"], t["received_at"], t["route_slug"], t["source"],
            t["email"], t["phone_e164"], t["status"], t["retry_attempts"], t["latency_ms"], t["dedupe_key"],
        ])
    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=reliability-traces.csv"},
    )


# --- DLQ ---
@app.get("/api/dlq")
async def api_dlq(status: str = "all") -> dict[str, Any]:
    return {"items": store.list_dlq(status=status)}


@app.post("/api/dlq/{dlq_id}/replay")
async def api_replay_dlq(dlq_id: str, override: ReplayOverrideRequest | None = None) -> dict[str, Any]:
    item = store.get_dlq_item(dlq_id)
    if not item:
        raise HTTPException(status_code=404, detail="DLQ item not found")
    route = store.get_route(item["route_slug"]) or store.list_routes()[0]
    raw_payload = (override.payload if (override and override.payload) else item["payload"])
    replay_payload = LeadWebhookPayload(**{**raw_payload, "simulate_upstream": "ok"})
    res = await _execute_route_pipeline(
        route,
        replay_payload,
        dedupe_key_header=f"replay_{dlq_id}",
        signature_header=None,
        raw_body=b"{}",
        secret_override="",
        force_live_ok=True,
    )
    if res["status"] == "processed":
        store.mark_dlq_replayed(dlq_id)
    return {"replayed": res["status"] == "processed", "dlq_id": dlq_id, "result": res}


@app.post("/api/dlq/replay-all")
async def api_replay_all_dlq() -> dict[str, Any]:
    pending = store.list_dlq(status="pending")
    replayed = 0
    for item in pending:
        res = await api_replay_dlq(item["dlq_id"])
        if res["replayed"]:
            replayed += 1
    return {"total_pending": len(pending), "replayed": replayed}


@app.delete("/api/dlq/{dlq_id}")
async def api_delete_dlq(dlq_id: str) -> dict[str, Any]:
    if not store.delete_dlq_item(dlq_id):
        raise HTTPException(status_code=404, detail="DLQ item not found")
    return {"deleted": True, "dlq_id": dlq_id}


# --- Demo Seed & Reset ---
@app.post("/api/demo/seed")
async def api_seed_demo() -> dict[str, Any]:
    store.ensure_default_routes()
    hs_route = store.get_route("hubspot-leads") or store.list_routes()[0]
    st_route = store.get_route("stripe-billing") or hs_route
    n8n_route = store.get_route("n8n-crm-bridge") or hs_route

    scenarios = [
        (
            hs_route,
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
            hs_route,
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
            n8n_route,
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
            st_route,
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
            n8n_route,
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
            hs_route,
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
    for rt, key, pl in scenarios:
        res = await _execute_route_pipeline(
            rt,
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
