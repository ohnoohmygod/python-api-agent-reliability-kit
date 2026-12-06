from __future__ import annotations

import csv
import hmac
import io
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from reliability_kit.adapters import NormalizedEvent, normalize_incoming_webhook
from reliability_kit.alerts import send_failure_alert
from reliability_kit.auth import derive_session_token, get_admin_api_key, is_demo_mode_enabled, require_admin
from reliability_kit.forwarder import forward_to_destination
from reliability_kit.llm_client import extract_lead_structured, test_llm_connection
from reliability_kit.security import validate_outbound_url, verify_signature
from reliability_kit.storage import SQLiteReliabilityStore

STATIC_DIR = Path(__file__).parent / "static"
DB_PATH = os.environ.get("RELIABILITY_DB_PATH", str(Path(__file__).parent.parent / "data" / "reliability_events.db"))
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
MAX_PAYLOAD_BYTES = int(os.environ.get("MAX_PAYLOAD_BYTES", str(1024 * 1024)))  # 1 MiB guard

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,48}$")

app = FastAPI(
    title="Sync Guard — Webhook & AI Reliability Gateway",
    version="0.4.0",
    description="Self-hosted Webhook & AI Automation Reliability Gateway with native Stripe/HubSpot v3 verification, raw JSON pass-through, atomic SQLite WAL deduplication, async 202 delivery, DLQ edit/replay, and Executive Health Dashboard.",
)

store = SQLiteReliabilityStore(db_path=DB_PATH, ttl_seconds=3600)
idempotency_store = store


class RouteUpsertRequest(BaseModel):
    slug: str
    name: str
    source_type: str = "generic"
    destination_url: str
    auth_header: str = "__KEEP__"
    signing_secret: str = "__KEEP__"
    idempotency_ttl: int | None = Field(default=None, ge=10, le=604800)
    max_retries: int | None = Field(default=None, ge=1, le=10)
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
    payload: Any = None


class LoginRequest(BaseModel):
    api_key: str


class DemoSimulateRequest(BaseModel):
    route_slug: str = "hubspot-leads"
    email: str = ""
    phone: str = ""
    message: str = ""
    idempotency_key: str | None = None
    mock_llm_raw: str | None = None
    simulate_upstream: Literal["ok", "rate_limit_429", "outage_503"] | None = None


async def _deliver_single_event(
    *,
    trace_id: str,
    route: dict[str, Any],
    ev: NormalizedEvent,
    sig_detail: str,
    t0: float,
    mock_llm_raw: str | None = None,
    simulate_override: str | None = None,
    suppress_alerts: bool = False,
    force_live_ok: bool = False,
    existing_dlq_id: str | None = None,
) -> dict[str, Any]:
    """Execute LLM enrichment (optional), real HTTP forwarding with backoff, DLQ & alerting."""
    steps: list[dict[str, Any]] = [
        {"name": "HMAC Signature Verify", "status": "ok", "duration_ms": 0.1, "detail": sig_detail},
        {"name": "Normalize & Dedupe", "status": "ok", "duration_ms": 0.1, "detail": f"key={ev.dedupe_key} · hit=false"},
    ]

    def add_step(name: str, status: str, duration_ms: float, detail: str) -> None:
        steps.append({"name": name, "status": status, "duration_ms": round(duration_ms, 2), "detail": detail})

    # 1. Optional LLM Structured Extraction (with real fallback status tracking)
    s1 = time.perf_counter()
    used_fallback = False
    llm_attempted = False
    extraction_dict: dict[str, Any] | None = None
    if route["enable_llm_extract"] and (ev.message or mock_llm_raw is not None):
        settings = store.get_settings()
        llm_attempted = bool(settings.get("llm_api_key")) or (mock_llm_raw is not None)
        llm_res = await extract_lead_structured(
            ev.message,
            base_url=settings.get("llm_base_url", ""),
            api_key=settings.get("llm_api_key", ""),
            model=settings.get("llm_model", "models/gemini-flash-lite-latest"),
            timeout_seconds=float(settings.get("llm_timeout_seconds", "10") or 10),
            mock_llm_raw=mock_llm_raw,
        )
        extraction_dict = llm_res.extraction.model_dump()
        used_fallback = llm_res.extraction.used_fallback and llm_attempted
        add_step(
            "LLM Schema Guard",
            "warn" if used_fallback else "ok",
            (time.perf_counter() - s1) * 1000,
            llm_res.detail,
        )
    else:
        add_step(
            "LLM Schema Guard",
            "skipped",
            (time.perf_counter() - s1) * 1000,
            "disabled on route" if not route["enable_llm_extract"] else "no text message",
        )

    # Preserve raw webhook JSON untouched for real Stripe/HubSpot/n8n pass-through
    outbound_payload: Any
    if isinstance(ev.raw_payload, dict) and extraction_dict is not None:
        outbound_payload = {**ev.raw_payload, "_sync_guard": {"route": route["slug"], "email": ev.email, "phone_e164": ev.phone_e164, "extraction": extraction_dict}}
    else:
        outbound_payload = ev.raw_payload

    summary_text = f"[{route['name']}] {ev.email or ev.event_type}: {ev.message[:180]}"

    # 2. Real HTTP(S) Forwarding with 429/5xx Backoff
    s2 = time.perf_counter()
    dest_url = (
        "internal://sink/ok"
        if (force_live_ok and route["destination_url"].startswith("internal://"))
        else route["destination_url"]
    )
    fwd = await forward_to_destination(
        dest_url,
        outbound_payload,
        auth_header=route["auth_header"],
        max_attempts=route["max_retries"],
        summary_text=summary_text,
        simulate_override=None if force_live_ok else simulate_override,
    )
    add_step(
        "CRM Sync (Backoff)",
        "ok" if fwd.ok else "error",
        (time.perf_counter() - s2) * 1000,
        fwd.detail,
    )

    data_snapshot = {
        "route": route["slug"],
        "source": ev.event_type,
        "email": ev.email,
        "phone_e164": ev.phone_e164,
        "message": ev.message,
        "extraction": extraction_dict,
        "delivery": fwd.detail,
    }
    total_ms = (time.perf_counter() - t0) * 1000

    if not fwd.ok:
        # Release idempotency lock so a future replay/retry can succeed cleanly
        store.release_idempotency(ev.dedupe_key)
        result: dict[str, Any] = {
            "status": "dlq",
            "route": route["slug"],
            "dedupe_key": ev.dedupe_key,
            "error": fwd.detail,
            "data": data_snapshot,
        }
        store.record_trace(
            trace_id=trace_id,
            route_slug=route["slug"],
            source=ev.event_type,
            dedupe_key=ev.dedupe_key,
            email=ev.email,
            phone_e164=ev.phone_e164,
            status="dlq",
            latency_ms=total_ms,
            retry_attempts=fwd.retries,
            used_fallback=used_fallback,
            signature_status=sig_detail,
            steps=steps,
            payload=ev.raw_payload,
            result=result,
            error_message=fwd.detail,
        )
        if existing_dlq_id:
            store.update_dlq_failure(
                existing_dlq_id,
                reason=fwd.detail,
                extra_attempts=fwd.retries + 1,
                payload=ev.raw_payload,
            )
            dlq_id = existing_dlq_id
        else:
            dlq_id = store.enqueue_dlq(
                trace_id=trace_id,
                route_slug=route["slug"],
                source=ev.event_type,
                reason=fwd.detail,
                payload=ev.raw_payload,
                attempts=fwd.retries + 1,
                dedupe_key=ev.dedupe_key,
            )
        if not suppress_alerts:
            alert_url = store.get_settings().get("alert_webhook_url", "")
            if alert_url:
                await send_failure_alert(
                    alert_url,
                    title="Delivery Saved for Retry",
                    route_slug=route["slug"],
                    customer_email=ev.email,
                    reason=fwd.detail,
                    dlq_id=dlq_id,
                )
        result["trace_id"] = trace_id
        result["dlq_id"] = dlq_id
        return result

    trace_status = "fallback_used" if used_fallback else "processed"
    response: dict[str, Any] = {
        "status": "processed",
        "route": route["slug"],
        "dedupe_key": ev.dedupe_key,
        "data": data_snapshot,
    }
    store.finalize_idempotency(ev.dedupe_key, data_snapshot)
    store.record_trace(
        trace_id=trace_id,
        route_slug=route["slug"],
        source=ev.event_type,
        dedupe_key=ev.dedupe_key,
        email=ev.email,
        phone_e164=ev.phone_e164,
        status=trace_status,
        latency_ms=total_ms,
        retry_attempts=fwd.retries,
        used_fallback=used_fallback,
        signature_status=sig_detail,
        steps=steps,
        payload=ev.raw_payload,
        result=response,
    )
    response["trace_id"] = trace_id
    return response


async def _handle_ingest_raw(
    route: dict[str, Any],
    request: Request,
    background_tasks: BackgroundTasks,
    *,
    sync_mode: bool = False,
    idempotency_header: str | None = None,
    signature_header: str | None = None,
) -> JSONResponse:
    t0 = time.perf_counter()
    raw_body = await request.body()
    if len(raw_body) > MAX_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit")

    try:
        raw_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    # 1. Native Signature Verification (Stripe v1 / HubSpot v3 / Generic HMAC)
    active_secret = route["signing_secret"] or WEBHOOK_SECRET
    sig_ok, sig_detail = verify_signature(
        raw_body,
        signature_header,
        active_secret,
        source_type=route["source_type"],
        headers=dict(request.headers),
        method=request.method,
        full_uri=str(request.url),
    )
    if not sig_ok:
        total_ms = (time.perf_counter() - t0) * 1000
        store.record_trace(
            route_slug=route["slug"],
            source=route["source_type"],
            dedupe_key=idempotency_header or "unverified",
            email="",
            phone_e164="",
            status="rejected_auth",
            latency_ms=total_ms,
            retry_attempts=0,
            used_fallback=False,
            signature_status=sig_detail,
            steps=[{"name": "HMAC Signature Verify", "status": "error", "duration_ms": round(total_ms, 2), "detail": sig_detail}],
            payload=raw_json if isinstance(raw_json, (dict, list)) else {"raw": str(raw_json)},
            result={"error": sig_detail},
            error_message="Webhook signature verification failed",
        )
        raise HTTPException(status_code=401, detail=f"Webhook signature rejected: {sig_detail}")

    # 2. Normalize (supports HubSpot JSON array, Stripe nested event, or generic object)
    events = normalize_incoming_webhook(
        raw_json,
        raw_body=raw_body,
        route_slug=route["slug"],
        source_type=route["source_type"],
        idempotency_header=idempotency_header,
    )

    outcomes: list[dict[str, Any]] = []
    for ev in events:
        acquired, existing = store.reserve_idempotency(
            ev.dedupe_key,
            ev.dedupe_key,
            ttl_seconds=route["idempotency_ttl"],
        )
        if not acquired:
            total_ms = (time.perf_counter() - t0) * 1000
            dup_resp = {
                "status": "duplicate_ignored",
                "route": route["slug"],
                "dedupe_key": ev.dedupe_key,
                "data": existing,
            }
            tid = store.record_trace(
                route_slug=route["slug"],
                source=ev.event_type,
                dedupe_key=ev.dedupe_key,
                email=ev.email,
                phone_e164=ev.phone_e164,
                status="duplicate_ignored",
                latency_ms=total_ms,
                retry_attempts=0,
                used_fallback=False,
                signature_status=sig_detail,
                steps=[
                    {"name": "HMAC Signature Verify", "status": "ok", "duration_ms": 0.1, "detail": sig_detail},
                    {"name": "Normalize & Dedupe", "status": "skipped", "duration_ms": 0.1, "detail": f"key={ev.dedupe_key} · hit=true"},
                ],
                payload=ev.raw_payload,
                result=dup_resp,
            )
            dup_resp["trace_id"] = tid
            outcomes.append(dup_resp)
            continue

        tid = f"trc_{uuid.uuid4().hex[:12]}"
        if sync_mode:
            res = await _deliver_single_event(
                trace_id=tid,
                route=route,
                ev=ev,
                sig_detail=sig_detail,
                t0=t0,
            )
            outcomes.append(res)
        else:
            # Record queued trace immediately and return 202 Accepted in < 20ms
            store.record_trace(
                trace_id=tid,
                route_slug=route["slug"],
                source=ev.event_type,
                dedupe_key=ev.dedupe_key,
                email=ev.email,
                phone_e164=ev.phone_e164,
                status="queued",
                latency_ms=(time.perf_counter() - t0) * 1000,
                retry_attempts=0,
                used_fallback=False,
                signature_status=sig_detail,
                steps=[
                    {"name": "HMAC Signature Verify", "status": "ok", "duration_ms": 0.1, "detail": sig_detail},
                    {"name": "Normalize & Dedupe", "status": "ok", "duration_ms": 0.1, "detail": f"key={ev.dedupe_key} · hit=false"},
                ],
                payload=ev.raw_payload,
                result={"status": "accepted", "trace_id": tid},
            )
            background_tasks.add_task(
                _deliver_single_event,
                trace_id=tid,
                route=route,
                ev=ev,
                sig_detail=sig_detail,
                t0=t0,
            )
            outcomes.append(
                {
                    "status": "accepted",
                    "route": route["slug"],
                    "dedupe_key": ev.dedupe_key,
                    "trace_id": tid,
                }
            )

    if len(outcomes) == 1:
        code = 200 if sync_mode or outcomes[0]["status"] == "duplicate_ignored" else 202
        return JSONResponse(status_code=code, content=outcomes[0])
    code = 200 if sync_mode else 202
    return JSONResponse(status_code=code, content={"status": "batch_accepted" if not sync_mode else "batch_processed", "count": len(outcomes), "results": outcomes})


# --- Public Pages & Health ---
@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "version": app.version,
        "storage": "sqlite_wal" if store.db_path != ":memory:" else "sqlite_memory",
        "admin_auth_enabled": bool(get_admin_api_key()),
        "demo_mode_enabled": is_demo_mode_enabled(),
    }


# --- Public Webhook Ingestion Endpoints ---
@app.post("/ingest/{route_slug}")
async def ingest_by_route(
    route_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    sync: bool = False,
    x_idempotency_key: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
) -> JSONResponse:
    route = store.get_route(route_slug)
    if not route:
        raise HTTPException(status_code=404, detail=f"Route '{route_slug}' not found")
    if not route["enabled"]:
        raise HTTPException(status_code=403, detail=f"Route '{route_slug}' is disabled")
    return await _handle_ingest_raw(
        route,
        request,
        background_tasks,
        sync_mode=sync,
        idempotency_header=x_idempotency_key,
        signature_header=x_webhook_signature,
    )


@app.post("/webhooks/lead")
async def ingest_lead_legacy(
    request: Request,
    background_tasks: BackgroundTasks,
    x_idempotency_key: str | None = Header(default=None),
    x_webhook_signature: str | None = Header(default=None),
) -> JSONResponse:
    route = store.get_route("hubspot-leads") or store.list_routes()[0]
    return await _handle_ingest_raw(
        route,
        request,
        background_tasks,
        sync_mode=True,
        idempotency_header=x_idempotency_key,
        signature_header=x_webhook_signature,
    )


# --- Admin Auth Endpoints ---
@app.get("/api/auth/status")
async def api_auth_status(request: Request) -> dict[str, Any]:
    expected = get_admin_api_key()
    if not expected:
        return {"auth_required": False, "authenticated": True, "demo_mode": is_demo_mode_enabled()}
    cookie = request.cookies.get("sg_admin_session", "").strip()
    hdr = request.headers.get("x-admin-key", "").strip()
    authed = bool(
        (cookie and hmac.compare_digest(derive_session_token(expected), cookie))
        or (hdr and hmac.compare_digest(expected, hdr))
    )
    return {"auth_required": True, "authenticated": authed, "demo_mode": is_demo_mode_enabled()}


@app.post("/api/auth/login")
async def api_auth_login(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    expected = get_admin_api_key()
    if not expected:
        return {"authenticated": True}
    if not hmac.compare_digest(expected, req.api_key.strip()):
        raise HTTPException(status_code=401, detail="Invalid admin key")
    is_https = request.url.scheme == "https" or os.environ.get("COOKIE_SECURE", "").lower() in ("1", "true", "yes")
    response.set_cookie(
        key="sg_admin_session",
        value=derive_session_token(expected),
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=86400 * 7,
    )
    return {"authenticated": True}


@app.post("/api/auth/logout")
async def api_auth_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie("sg_admin_session")
    return {"authenticated": False}


# --- Protected Admin APIs ---
@app.get("/api/routes", dependencies=[Depends(require_admin)])
async def api_list_routes() -> dict[str, Any]:
    return {"routes": store.list_routes(mask_secrets=True)}


@app.post("/api/routes", dependencies=[Depends(require_admin)])
async def api_upsert_route(req: RouteUpsertRequest) -> dict[str, Any]:
    slug = req.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(status_code=400, detail="Route slug must be 2-49 lowercase alphanumeric/hyphen characters")
    ok_url, reason = validate_outbound_url(req.destination_url, allow_internal_sink=is_demo_mode_enabled())
    if not ok_url:
        raise HTTPException(status_code=400, detail=reason)
    # Prevent auth_header exfiltration when changing an existing route's destination URL
    existing = store.get_route(slug)
    if existing and existing["auth_header"]:
        if req.destination_url.strip().rstrip("/") != existing["destination_url"].strip().rstrip("/"):
            if req.auth_header == "__KEEP__":
                raise HTTPException(
                    status_code=400,
                    detail="For security, changing Destination URL requires re-entering the Access Header.",
                )
    saved = store.upsert_route(req.model_dump())
    return {"route": store.public_route(saved)}


@app.post("/api/routes/generate-secret", dependencies=[Depends(require_admin)])
async def api_generate_secret() -> dict[str, str]:
    return {"secret": store.generate_secret()}


@app.delete("/api/routes/{slug}", dependencies=[Depends(require_admin)])
async def api_delete_route(slug: str) -> dict[str, Any]:
    routes = store.list_routes()
    if len(routes) <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last remaining route")
    if not store.delete_route(slug):
        raise HTTPException(status_code=404, detail="Route not found")
    return {"deleted": True, "slug": slug}


@app.get("/api/settings", dependencies=[Depends(require_admin)])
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


@app.put("/api/settings", dependencies=[Depends(require_admin)])
async def api_update_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
    current = store.get_settings()
    updates = {k: v for k, v in req.model_dump().items() if v is not None}

    if "llm_base_url" in updates and updates["llm_base_url"]:
        ok_llm, reason = validate_outbound_url(updates["llm_base_url"], allow_internal_sink=False)
        if not ok_llm:
            raise HTTPException(status_code=400, detail=f"Invalid LLM Base URL: {reason}")
        # Prevent API key exfiltration: changing base URL requires providing a new key or clearing the old key
        if updates["llm_base_url"].rstrip("/") != current["llm_base_url"].rstrip("/"):
            if updates.get("llm_api_key") in (None, "__KEEP__") and current.get("llm_api_key"):
                raise HTTPException(
                    status_code=400,
                    detail="For security, changing LLM Base URL requires re-entering the API key.",
                )

    if "alert_webhook_url" in updates and updates["alert_webhook_url"]:
        ok_al, reason = validate_outbound_url(updates["alert_webhook_url"], allow_internal_sink=False)
        if not ok_al:
            raise HTTPException(status_code=400, detail=f"Invalid Alert Webhook URL: {reason}")

    if updates.get("llm_api_key") == "__KEEP__":
        updates.pop("llm_api_key", None)

    store.update_settings(updates)
    return await api_get_settings()


@app.post("/api/settings/test-llm", dependencies=[Depends(require_admin)])
async def api_test_llm() -> dict[str, Any]:
    s = store.get_settings()
    ok, msg = await test_llm_connection(
        base_url=s.get("llm_base_url", ""),
        api_key=s.get("llm_api_key", ""),
        model=s.get("llm_model", "models/gemini-flash-lite-latest"),
    )
    return {"ok": ok, "message": msg}


@app.post("/api/settings/test-alert", dependencies=[Depends(require_admin)])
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


@app.get("/api/metrics", dependencies=[Depends(require_admin)])
async def api_metrics() -> dict[str, Any]:
    return store.get_metrics()


@app.get("/api/analytics", dependencies=[Depends(require_admin)])
async def api_analytics() -> dict[str, Any]:
    return store.get_analytics()


@app.get("/api/traces", dependencies=[Depends(require_admin)])
async def api_traces(limit: int = 100, status: str = "all", route_slug: str = "all") -> dict[str, Any]:
    return {"traces": store.list_traces(limit=min(limit, 500), status=status, route_slug=route_slug)}


@app.get("/api/traces/export", dependencies=[Depends(require_admin)])
async def api_export_traces(format: Literal["json", "csv"] = "json", route_slug: str = "all"):
    traces = store.list_traces(limit=500, route_slug=route_slug)
    if format == "json":
        return JSONResponse(
            content={"exported_count": len(traces), "traces": traces},
            headers={"Content-Disposition": "attachment; filename=sync-guard-activity.json"},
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
        headers={"Content-Disposition": "attachment; filename=sync-guard-activity.csv"},
    )


@app.get("/api/dlq", dependencies=[Depends(require_admin)])
async def api_dlq(status: str = "all", limit: int = 200) -> dict[str, Any]:
    return {"items": store.list_dlq(limit=min(limit, 500), status=status)}


@app.post("/api/dlq/{dlq_id}/replay", dependencies=[Depends(require_admin)])
async def api_replay_dlq(dlq_id: str, override: ReplayOverrideRequest | None = None) -> dict[str, Any]:
    item = store.get_dlq_item(dlq_id)
    if not item:
        raise HTTPException(status_code=404, detail="Saved retry item not found")
    if item["status"] == "replayed":
        raise HTTPException(status_code=400, detail="This item has already been replayed.")
    route = store.get_route(item["route_slug"])
    if not route:
        raise HTTPException(
            status_code=404,
            detail=f"Original connection '{item['route_slug']}' was deleted; recreate it before replaying.",
        )
    raw_payload = override.payload if (override and override.payload is not None) else item["payload"]
    raw_bytes = json.dumps(raw_payload).encode("utf-8")
    orig_dedupe = item.get("dedupe_key") or f"replay_{dlq_id}"
    events = normalize_incoming_webhook(
        raw_payload,
        raw_body=raw_bytes,
        route_slug=route["slug"],
        source_type=route["source_type"],
        idempotency_header=orig_dedupe,
    )
    ev = events[0]
    store.release_idempotency(ev.dedupe_key)
    store.reserve_idempotency(ev.dedupe_key, ev.dedupe_key, ttl_seconds=route["idempotency_ttl"])
    tid = f"trc_{uuid.uuid4().hex[:12]}"
    res = await _deliver_single_event(
        trace_id=tid,
        route=route,
        ev=ev,
        sig_detail="admin_replay",
        t0=time.perf_counter(),
        force_live_ok=True,
        existing_dlq_id=dlq_id,
    )
    if res["status"] == "processed":
        store.mark_dlq_replayed(dlq_id)
    return {"replayed": res["status"] == "processed", "dlq_id": dlq_id, "result": res}


@app.post("/api/dlq/replay-all", dependencies=[Depends(require_admin)])
async def api_replay_all_dlq() -> dict[str, Any]:
    pending = store.list_dlq(status="pending", limit=200)
    replayed = 0
    for item in pending:
        try:
            res = await api_replay_dlq(item["dlq_id"])
            if res["replayed"]:
                replayed += 1
        except HTTPException:
            continue
    return {"total_pending": len(pending), "replayed": replayed}


@app.delete("/api/dlq/{dlq_id}", dependencies=[Depends(require_admin)])
async def api_delete_dlq(dlq_id: str) -> dict[str, Any]:
    if not store.delete_dlq_item(dlq_id):
        raise HTTPException(status_code=404, detail="Item not found")
    return {"deleted": True, "dlq_id": dlq_id}


# --- Demo / Sandbox Endpoints (Isolated from Production) ---
def _require_demo_mode() -> None:
    if not is_demo_mode_enabled():
        raise HTTPException(status_code=403, detail="Demo endpoints are disabled in production (set ENABLE_DEMO_MODE=true to enable).")


@app.post("/api/demo/simulate", dependencies=[Depends(require_admin)])
async def api_demo_simulate(req: DemoSimulateRequest) -> dict[str, Any]:
    _require_demo_mode()
    route = store.get_route(req.route_slug) or store.list_routes()[0]
    raw_obj = {"email": req.email, "phone": req.phone, "message": req.message}
    raw_bytes = json.dumps(raw_obj).encode("utf-8")
    ev = normalize_incoming_webhook(
        raw_obj,
        raw_body=raw_bytes,
        route_slug=route["slug"],
        source_type=route["source_type"],
        idempotency_header=req.idempotency_key,
    )[0]
    acquired, existing = store.reserve_idempotency(ev.dedupe_key, ev.dedupe_key, ttl_seconds=route["idempotency_ttl"])
    if not acquired:
        dup_resp = {"status": "duplicate_ignored", "route": route["slug"], "dedupe_key": ev.dedupe_key, "data": existing}
        tid = store.record_trace(
            route_slug=route["slug"],
            source=ev.event_type,
            dedupe_key=ev.dedupe_key,
            email=ev.email,
            phone_e164=ev.phone_e164,
            status="duplicate_ignored",
            latency_ms=0.4,
            retry_attempts=0,
            used_fallback=False,
            signature_status="demo_sandbox",
            steps=[
                {"name": "HMAC Signature Verify", "status": "ok", "duration_ms": 0.1, "detail": "verification_disabled"},
                {"name": "Normalize & Dedupe", "status": "skipped", "duration_ms": 0.1, "detail": f"key={ev.dedupe_key} · hit=true"},
            ],
            payload=raw_obj,
            result=dup_resp,
        )
        dup_resp["trace_id"] = tid
        return dup_resp

    return await _deliver_single_event(
        trace_id=f"trc_{uuid.uuid4().hex[:12]}",
        route=route,
        ev=ev,
        sig_detail="demo_sandbox",
        t0=time.perf_counter(),
        mock_llm_raw=req.mock_llm_raw,
        simulate_override=req.simulate_upstream,
        suppress_alerts=True,
    )


@app.post("/api/demo/seed", dependencies=[Depends(require_admin)])
async def api_seed_demo() -> dict[str, Any]:
    _require_demo_mode()
    store.ensure_default_routes()
    scenarios = [
        DemoSimulateRequest(
            route_slug="hubspot-leads",
            idempotency_key="evt_hs_9012",
            email="Rachel.Kim@KestrelDental.example",
            phone="(415) 555-0134",
            message="Inbound enterprise form: 18-clinic dental group requesting HubSpot CRM sync and annual quote ($4200)",
            mock_llm_raw='```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 4200}\n```',
            simulate_upstream="ok",
        ),
        DemoSimulateRequest(
            route_slug="hubspot-leads",
            idempotency_key="evt_hs_9012",
            email="rachel.kim@kestreldental.example ",
            phone="+14155550134",
            message="Inbound enterprise form: 18-clinic dental group requesting HubSpot CRM sync and annual quote ($4200)",
            simulate_upstream="ok",
        ),
        DemoSimulateRequest(
            route_slug="n8n-crm-bridge",
            idempotency_key="evt_n8n_4408",
            email="david.patel@brightlinelogistics.example",
            phone="(312) 555-0194",
            message="Urgent: CRM webhook sync failing on partner onboarding form for Midwest routes ($1800)",
            mock_llm_raw="Sure! Here is my analysis: the inbound lead looks qualified...",
            simulate_upstream="ok",
        ),
        DemoSimulateRequest(
            route_slug="stripe-billing",
            idempotency_key="evt_stripe_7721",
            email="billing@ridgewayhvac.example",
            phone="+1-512-555-0163",
            message="Invoice INV-2048 paid ($1450) — sync subscription renewal to ERP and billing ledger",
            mock_llm_raw='{"intent": "integration", "urgency": "normal", "estimated_budget_usd": 1450}',
            simulate_upstream="rate_limit_429",
        ),
        DemoSimulateRequest(
            route_slug="hubspot-leads",
            idempotency_key="evt_crm_5580",
            email="hannah.brooks@merceradvisory.example",
            phone="(617) 555-0178",
            message="Pricing page demo request: 12-person accounting team migrating CRM pipelines ($2400)",
            mock_llm_raw='{"intent": "general", "urgency": "high", "estimated_budget_usd": 2400}',
            simulate_upstream="outage_503",
        ),
    ]
    statuses = []
    for sc in scenarios:
        res = await api_demo_simulate(sc)
        statuses.append(res["status"])
    return {"seeded": len(statuses), "statuses": statuses}


@app.post("/api/demo/reset", dependencies=[Depends(require_admin)])
async def api_reset_demo() -> dict[str, Any]:
    _require_demo_mode()
    store.clear()
    return {"reset": True}
