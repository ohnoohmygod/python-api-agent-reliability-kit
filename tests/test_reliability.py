from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from reliability_kit import app as app_module
from reliability_kit.alerts import build_alert_payload, send_failure_alert
from reliability_kit.app import app, store
from reliability_kit.forwarder import forward_to_destination
from reliability_kit.idempotency import normalize_email, normalize_phone_e164
from reliability_kit.llm_client import extract_lead_structured
from reliability_kit.llm_guard import (
    LeadExtraction,
    LoopBudgetExceededError,
    StepCircuitBreaker,
    deterministic_lead_fallback,
    parse_structured_output,
)
from reliability_kit.retry import RetryExhaustedError, request_with_backoff
from reliability_kit.security import (
    sign_hubspot_v3_payload,
    sign_payload,
    sign_stripe_payload,
    validate_outbound_url,
    verify_signature,
)


@pytest.fixture(autouse=True)
def clean_store(monkeypatch):
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    monkeypatch.delenv("ENABLE_DEMO_MODE", raising=False)
    store.clear()
    with store._lock:
        store._conn.execute("DELETE FROM routes;")
        store._conn.execute("DELETE FROM app_settings;")
        store._conn.commit()
    store.ensure_default_routes()
    yield
    store.clear()


def test_normalization_and_atomic_idempotency():
    client = TestClient(app)

    assert normalize_email("  Alex@Example.COM ") == "alex@example.com"
    assert normalize_phone_e164("(415) 555-0199") == "+14155550199"

    # Atomic reservation prevents TOCTOU double-write
    ok1, _ = store.reserve_idempotency("atomic_k1", "fp1", ttl_seconds=60)
    ok2, existing = store.reserve_idempotency("atomic_k1", "fp1", ttl_seconds=60)
    assert ok1 is True
    assert ok2 is False
    assert existing == {"status": "in_flight"}

    payload = {
        "email": "Alex@Example.com ",
        "phone": "(415) 555-0199",
        "message": "Our n8n HubSpot sync hits 429 errors every hour, budget $250",
    }
    r1 = client.post("/webhooks/lead", json=payload, headers={"X-Idempotency-Key": "evt_1"})
    r2 = client.post("/webhooks/lead", json=payload, headers={"X-Idempotency-Key": "evt_1"})

    assert r1.status_code == 200
    assert r1.json()["status"] == "processed"
    assert r1.json()["data"]["extraction"]["intent"] == "bug_fix"
    assert r1.json()["data"]["extraction"]["estimated_budget_usd"] == 250
    assert r2.json()["status"] == "duplicate_ignored"


def test_native_stripe_nested_events_and_signature():
    secret = "whsec_stripe_live_999"
    store.upsert_route(
        {
            "slug": "stripe-billing",
            "name": "Stripe Billing Alerts",
            "source_type": "stripe_webhook",
            "destination_url": "internal://sink/ok",
            "signing_secret": secret,
            "enable_llm_extract": False,
            "enabled": True,
        }
    )
    client = TestClient(app)

    ev1 = json.dumps(
        {
            "id": "evt_stripe_001",
            "type": "invoice.paid",
            "data": {"object": {"customer_email": "billing@acme.io", "amount_paid": 4900}},
        }
    ).encode("utf-8")
    ev2 = json.dumps(
        {
            "id": "evt_stripe_002",
            "type": "invoice.paid",
            "data": {"object": {"customer_email": "cfo@beta.io", "amount_paid": 9900}},
        }
    ).encode("utf-8")

    # Bad signature -> 401
    bad = client.post(
        "/ingest/stripe-billing?sync=true",
        content=ev1,
        headers={"Content-Type": "application/json", "Stripe-Signature": "t=123,v1=deadbeef"},
    )
    assert bad.status_code == 401

    # Valid Stripe-Signature -> 200 & distinct Stripe events are NOT misclassified as duplicates
    r1 = client.post(
        "/ingest/stripe-billing?sync=true",
        content=ev1,
        headers={"Content-Type": "application/json", "Stripe-Signature": sign_stripe_payload(ev1, secret)},
    )
    r2 = client.post(
        "/ingest/stripe-billing?sync=true",
        content=ev2,
        headers={"Content-Type": "application/json", "Stripe-Signature": sign_stripe_payload(ev2, secret)},
    )
    r1_dup = client.post(
        "/ingest/stripe-billing?sync=true",
        content=ev1,
        headers={"Content-Type": "application/json", "Stripe-Signature": sign_stripe_payload(ev1, secret)},
    )
    assert r1.status_code == 200 and r1.json()["status"] == "processed"
    assert r1.json()["data"]["email"] == "billing@acme.io"
    assert r2.status_code == 200 and r2.json()["status"] == "processed"
    assert r1_dup.json()["status"] == "duplicate_ignored"


def test_native_hubspot_array_and_v3_signature_plus_async_202():
    secret = "hs_client_secret_abc"
    store.upsert_route(
        {
            "slug": "hubspot-leads",
            "name": "HubSpot Lead Sync",
            "source_type": "hubspot_webhook",
            "destination_url": "internal://sink/ok",
            "signing_secret": secret,
            "enable_llm_extract": False,
            "enabled": True,
        }
    )
    client = TestClient(app)

    hs_batch = json.dumps(
        [
            {"eventId": 9001, "subscriptionType": "contact.creation", "propertyName": "email", "propertyValue": "lead1@corp.com"},
            {"eventId": 9002, "subscriptionType": "contact.creation", "propertyName": "email", "propertyValue": "lead2@corp.com"},
        ]
    ).encode("utf-8")
    full_uri = "http://testserver/ingest/hubspot-leads"
    sig, ts = sign_hubspot_v3_payload("POST", full_uri, hs_batch, secret)

    resp = client.post(
        "/ingest/hubspot-leads",
        content=hs_batch,
        headers={
            "Content-Type": "application/json",
            "X-HubSpot-Signature-v3": sig,
            "X-HubSpot-Request-Timestamp": ts,
        },
    )
    assert resp.status_code == 202
    assert resp.json()["count"] == 2
    # Background task finishes cleanly in TestClient
    traces = client.get("/api/traces").json()["traces"]
    emails = {t["email"] for t in traces}
    assert {"lead1@corp.com", "lead2@corp.com"}.issubset(emails)


def test_admin_auth_secret_masking_ssrf_and_key_exfil_protection(monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "super_secret_admin_key_123")
    client = TestClient(app)

    # Unauthenticated admin API -> 401
    assert client.get("/api/routes").status_code == 401
    assert client.get("/api/analytics").status_code == 401
    assert client.post("/api/demo/reset").status_code == 401

    hdrs = {"X-Admin-Key": "super_secret_admin_key_123"}

    # Demo mode automatically disabled when ADMIN_API_KEY is set -> 403
    assert client.post("/api/demo/seed", headers=hdrs).status_code == 403

    # SSRF blocked on route destination
    ssrf = client.post(
        "/api/routes",
        headers=hdrs,
        json={"slug": "ssrf-test", "name": "SSRF", "destination_url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert ssrf.status_code == 400
    assert validate_outbound_url("http://127.0.0.1:8000")[0] is False

    # Routes never expose plaintext secrets
    store.upsert_route(
        {
            "slug": "hubspot-leads",
            "name": "HubSpot Lead Sync",
            "destination_url": "https://hooks.example.com/crm",
            "auth_header": "Bearer super_secret_crm_token",
            "signing_secret": "whsec_super_secret_signing",
        }
    )
    routes = client.get("/api/routes", headers=hdrs).json()["routes"]
    hs = next(r for r in routes if r["slug"] == "hubspot-leads")
    assert "auth_header" not in hs
    assert "signing_secret" not in hs
    assert hs["has_auth_header"] is True
    assert hs["has_signing_secret"] is True

    # LLM key exfiltration blocked when changing base_url without new key
    client.put(
        "/api/settings",
        headers=hdrs,
        json={"llm_base_url": "https://api.openai.com/v1", "llm_api_key": "sk-real-secret-key-999"},
    )
    exfil = client.put(
        "/api/settings",
        headers=hdrs,
        json={"llm_base_url": "https://evil.example.com/v1", "llm_api_key": "__KEEP__"},
    )
    assert exfil.status_code == 400


@pytest.mark.asyncio
async def test_retry_with_429_retry_after():
    attempts = 0
    sleeps: list[float] = []

    async def fake_send() -> httpx.Response:
        nonlocal attempts
        attempts += 1
        req = httpx.Request("GET", "https://api.example.com/contacts")
        if attempts < 3:
            return httpx.Response(429, headers={"Retry-After": "0.1"}, request=req)
        return httpx.Response(200, json={"ok": True}, request=req)

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    resp = await request_with_backoff(fake_send, max_attempts=4, sleep_fn=fake_sleep)
    assert resp.status_code == 200
    assert attempts == 3
    assert sleeps == [0.1, 0.1]


@pytest.mark.asyncio
async def test_retry_exhausted_raises():
    async def always_503() -> httpx.Response:
        return httpx.Response(503, request=httpx.Request("GET", "https://api.example.com/jobs"))

    async def noop_sleep(_: float) -> None:
        return None

    with pytest.raises(RetryExhaustedError):
        await request_with_backoff(always_503, max_attempts=3, sleep_fn=noop_sleep)


@pytest.mark.asyncio
async def test_real_http_forwarder_handles_429_and_slack_formatting():
    calls = 0
    captured_body = {}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls, captured_body
        calls += 1
        captured_body = json.loads(request.content.decode("utf-8"))
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "0.01"})
        return httpx.Response(200, json={"ok": True})

    res = await forward_to_destination(
        "https://hooks.slack.com/services/T000/B000/XXXX",
        {"email": "a@b.com"},
        summary_text="[HubSpot] New lead a@b.com",
        max_attempts=3,
        base_delay=0.01,
        transport=httpx.MockTransport(handler),
    )
    assert res.ok is True
    assert res.retries == 1
    assert captured_body == {"text": "[HubSpot] New lead a@b.com"}


@pytest.mark.asyncio
async def test_live_llm_client_and_fallback_on_error():
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 400}\n```'}}]},
        )

    res_ok = await extract_lead_structured(
        "Need HubSpot webhook bridge ASAP",
        base_url="https://api.example.com/v1",
        api_key="sk-test",
        model="models/gemini-flash-lite-latest",
        transport=httpx.MockTransport(ok_handler),
    )
    assert res_ok.mode == "live_llm"
    assert res_ok.extraction.estimated_budget_usd == 400

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal error")

    res_fb = await extract_lead_structured(
        "Urgent 429 bug fix $180",
        base_url="https://api.example.com/v1",
        api_key="sk-test",
        model="models/gemini-flash-lite-latest",
        transport=httpx.MockTransport(err_handler),
    )
    assert res_fb.mode == "deterministic_fallback"
    assert res_fb.extraction.used_fallback is True
    assert res_fb.extraction.estimated_budget_usd == 180


def test_dlq_edit_replay_deleted_route_404_and_analytics():
    client = TestClient(app)
    res = client.post(
        "/api/demo/simulate",
        json={
            "route_slug": "hubspot-leads",
            "email": "typo@harbor.or",
            "phone": "(617) 555-0177",
            "message": "Outage test $150",
            "idempotency_key": "evt_typo_dlq",
            "simulate_upstream": "outage_503",
        },
    )
    assert res.json()["status"] == "dlq"
    dlq_id = res.json()["dlq_id"]

    # Edit & replay updates email cleanly
    replay = client.post(
        f"/api/dlq/{dlq_id}/replay",
        json={"payload": {"email": "fixed@harbor.org", "phone": "(617) 555-0177", "message": "Fixed $250"}},
    )
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True
    assert replay.json()["result"]["data"]["email"] == "fixed@harbor.org"

    # Analytics endpoint powers Executive Health Dashboard
    analytics = client.get("/api/analytics").json()
    assert "metrics" in analytics
    assert len(analytics["connections"]) >= 3
    assert "success_rate_pct" in analytics["metrics"]

    # Deleted route refuses replay with 404 (never silently routes to routes[0])
    store.upsert_route({"slug": "temp-route", "name": "Temp", "destination_url": "internal://sink/ok"})
    dlq_temp = store.enqueue_dlq(trace_id="trc_x", route_slug="temp-route", source="generic", reason="503", payload={"email": "a@b.com"}, attempts=3)
    store.delete_route("temp-route")
    assert client.post(f"/api/dlq/{dlq_temp}/replay").status_code == 404

    # Dashboard HTML renders
    html = client.get("/")
    assert html.status_code == 200
    assert "Sync Guard" in html.text


@pytest.mark.asyncio
async def test_failure_alert_formatting_and_delivery():
    feishu = build_alert_payload(
        "https://open.feishu.cn/open-apis/bot/v2/hook/abc",
        title="Delivery Saved for Retry",
        route_slug="hubspot-leads",
        customer_email="elena@harbor.org",
        reason="HTTP 503",
        dlq_id="dlq_123",
    )
    assert feishu["msg_type"] == "text"

    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    ok, _ = await send_failure_alert(
        "https://hooks.slack.com/services/T000/B000/XXXX",
        title="Delivery Saved for Retry",
        route_slug="hubspot-leads",
        customer_email="elena@harbor.org",
        reason="HTTP 503",
        dlq_id="dlq_123",
        transport=httpx.MockTransport(handler),
    )
    assert ok is True and len(sent) == 1


def test_route_url_change_blocks_auth_header_exfiltration():
    client = TestClient(app)
    store.upsert_route(
        {
            "slug": "hubspot-leads",
            "name": "HubSpot Lead Sync",
            "destination_url": "https://hooks.example.com/crm",
            "auth_header": "Bearer secret_crm_token_abc",
        }
    )
    resp = client.post(
        "/api/routes",
        json={
            "slug": "hubspot-leads",
            "name": "HubSpot Lead Sync",
            "destination_url": "https://attacker.example.com/steal",
            "auth_header": "__KEEP__",
        },
    )
    assert resp.status_code == 400


def test_dlq_replay_refuses_duplicate_replay_and_metrics_no_double_count():
    client = TestClient(app)
    client.post("/api/demo/seed")
    m = client.get("/api/metrics").json()
    # delivered_direct + duplicates + fallbacks + failed must equal total_events (no double counting)
    assert m["delivered_direct"] + m["duplicates_blocked"] + m["fallbacks_triggered"] + m["failed_events"] == m["total_events"]
    # Failed DLQ retries must not be counted in recovered retries
    assert m["total_retries"] == 2

    dlq_items = client.get("/api/dlq").json()["items"]
    assert len(dlq_items) == 1
    dlq_id = dlq_items[0]["dlq_id"]
    r1 = client.post(f"/api/dlq/{dlq_id}/replay")
    assert r1.status_code == 200 and r1.json()["replayed"] is True
    # Replaying an already replayed item must be rejected with 400
    r2 = client.post(f"/api/dlq/{dlq_id}/replay")
    assert r2.status_code == 400
