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
from reliability_kit.security import sign_payload, verify_signature


@pytest.fixture(autouse=True)
def clean_store():
    store.clear()
    store.ensure_default_routes()
    yield
    store.clear()


def test_normalization_and_webhook_idempotency():
    client = TestClient(app)

    assert normalize_email("  Alex@Example.COM ") == "alex@example.com"
    assert normalize_phone_e164("(415) 555-0199") == "+14155550199"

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

    metrics = client.get("/api/metrics").json()
    assert metrics["total_events"] == 2
    assert metrics["duplicates_blocked"] == 1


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
        req = httpx.Request("GET", "https://api.example.com/jobs")
        return httpx.Response(503, request=req)

    async def noop_sleep(_: float) -> None:
        return None

    with pytest.raises(RetryExhaustedError):
        await request_with_backoff(always_503, max_attempts=3, sleep_fn=noop_sleep)


@pytest.mark.asyncio
async def test_real_http_forwarder_handles_429_and_auth():
    calls = 0
    captured_auth = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls, captured_auth
        calls += 1
        captured_auth = request.headers.get("Authorization", "")
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "0.01"})
        return httpx.Response(200, json={"received": True})

    res = await forward_to_destination(
        "https://hooks.example.com/crm",
        {"email": "a@b.com"},
        auth_header="Bearer tok_123",
        max_attempts=3,
        base_delay=0.01,
        transport=httpx.MockTransport(handler),
    )
    assert res.ok is True
    assert res.status_code == 200
    assert res.retries == 1
    assert captured_auth == "Bearer tok_123"


@pytest.mark.asyncio
async def test_live_llm_client_and_fallback_on_error():
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 400}\n```'
                        }
                    }
                ]
            },
        )

    res_ok = await extract_lead_structured(
        "Need HubSpot webhook bridge ASAP",
        base_url="https://api.example.com/v1",
        api_key="sk-test",
        model="gemini-2.5-flash",
        transport=httpx.MockTransport(ok_handler),
    )
    assert res_ok.mode == "live_llm"
    assert res_ok.extraction.intent == "integration"
    assert res_ok.extraction.estimated_budget_usd == 400

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal error")

    res_fb = await extract_lead_structured(
        "Urgent 429 bug fix $180",
        base_url="https://api.example.com/v1",
        api_key="sk-test",
        model="gemini-2.5-flash",
        transport=httpx.MockTransport(err_handler),
    )
    assert res_fb.mode == "deterministic_fallback"
    assert res_fb.extraction.used_fallback is True
    assert res_fb.extraction.intent == "bug_fix"
    assert res_fb.extraction.estimated_budget_usd == 180


def test_llm_guard_parses_markdown_json_and_falls_back_on_garbage():
    fenced = 'Sure, here is the JSON:\n```json\n{"intent": "integration", "urgency": "high", "estimated_budget_usd": 300}\n```'
    parsed = parse_structured_output(
        fenced,
        LeadExtraction,
        fallback_fn=lambda: deterministic_lead_fallback("fallback"),
    )
    assert parsed.intent == "integration"
    assert parsed.used_fallback is False
    assert parsed.estimated_budget_usd == 300

    broken = "Sorry, I cannot output JSON right now."
    fallback = parse_structured_output(
        broken,
        LeadExtraction,
        fallback_fn=lambda: deterministic_lead_fallback("Urgent 429 bug fix $180"),
    )
    assert fallback.used_fallback is True
    assert fallback.intent == "bug_fix"
    assert fallback.estimated_budget_usd == 180


def test_step_circuit_breaker():
    breaker = StepCircuitBreaker(max_steps=3)
    assert breaker.tick("fetch") == 1
    assert breaker.tick("extract") == 2
    assert breaker.tick("validate") == 3
    with pytest.raises(LoopBudgetExceededError):
        breaker.tick("infinite_retry")


def test_hmac_signature_verification_and_rejection(monkeypatch):
    secret = "whsec_test_secret_123"
    raw = json.dumps({"email": "sec@example.com", "message": "test"}).encode("utf-8")
    good_sig = sign_payload(raw, secret)

    assert verify_signature(raw, good_sig, secret) == (True, "hmac_sha256_verified")
    assert verify_signature(raw, "sha256=deadbeef", secret) == (False, "signature_mismatch")
    assert verify_signature(raw, None, secret) == (False, "missing_signature_header")

    monkeypatch.setattr(app_module, "WEBHOOK_SECRET", secret)
    client = TestClient(app)

    bad = client.post(
        "/webhooks/lead",
        content=raw,
        headers={"Content-Type": "application/json", "X-Webhook-Signature": "sha256=bad"},
    )
    assert bad.status_code == 401

    good = client.post(
        "/webhooks/lead",
        content=raw,
        headers={"Content-Type": "application/json", "X-Webhook-Signature": good_sig},
    )
    assert good.status_code == 200
    assert good.json()["status"] == "processed"


def test_routes_crud_and_multi_route_ingest():
    client = TestClient(app)
    sec = client.post("/api/routes/generate-secret").json()["secret"]
    assert sec.startswith("whsec_")

    create = client.post(
        "/api/routes",
        json={
            "slug": "slack-alerts",
            "name": "Slack Alerts",
            "source_type": "slack_webhook",
            "destination_url": "internal://sink/ok",
            "signing_secret": "",
            "max_retries": 3,
            "idempotency_ttl": 1200,
            "enable_llm_extract": True,
            "enabled": True,
        },
    )
    assert create.status_code == 200
    assert create.json()["route"]["slug"] == "slack-alerts"

    r = client.post(
        "/ingest/slack-alerts",
        json={"email": "ops@slack.test", "message": "Urgent outage $300"},
        headers={"X-Idempotency-Key": "evt_slk_1"},
    )
    assert r.status_code == 200
    assert r.json()["route"] == "slack-alerts"

    # Disable route -> 403
    client.post(
        "/api/routes",
        json={
            "slug": "slack-alerts",
            "name": "Slack Alerts",
            "destination_url": "internal://sink/ok",
            "enabled": False,
        },
    )
    blocked = client.post("/ingest/slack-alerts", json={"email": "ops@slack.test", "message": "test"})
    assert blocked.status_code == 403

    deleted = client.delete("/api/routes/slack-alerts")
    assert deleted.status_code == 200


def test_dlq_single_and_bulk_replay_plus_export_and_settings():
    client = TestClient(app)
    for i in range(2):
        res = client.post(
            "/ingest/hubspot-leads",
            json={
                "email": f"ops{i}@harbor.io",
                "phone": "(617) 555-0177",
                "message": "Pipedrive 503 outage test $200",
                "simulate_upstream": "outage_503",
            },
            headers={"X-Idempotency-Key": f"evt_503_{i}"},
        )
        assert res.json()["status"] == "dlq"

    bulk = client.post("/api/dlq/replay-all").json()
    assert bulk["total_pending"] == 2
    assert bulk["replayed"] == 2

    # Export CSV & JSON
    csv_res = client.get("/api/traces/export?format=csv")
    assert csv_res.status_code == 200
    assert "trace_id,received_at,route_slug" in csv_res.text

    json_res = client.get("/api/traces/export?format=json")
    assert json_res.status_code == 200
    assert json_res.json()["exported_count"] >= 4

    # Settings masking
    upd = client.put(
        "/api/settings",
        json={"llm_model": "gemini-2.5-flash", "llm_api_key": "AIzaSyTestSecretKey12345"},
    ).json()["settings"]
    assert upd["llm_model"] == "gemini-2.5-flash"
    assert upd["has_llm_api_key"] is True
    assert "TestSecret" not in upd["llm_api_key_masked"]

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
    assert "elena@harbor.org" in feishu["content"]["text"]

    sent_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    ok, msg = await send_failure_alert(
        "https://hooks.slack.com/services/T000/B000/XXXX",
        title="Delivery Saved for Retry",
        route_slug="hubspot-leads",
        customer_email="elena@harbor.org",
        reason="HTTP 503",
        dlq_id="dlq_123",
        transport=httpx.MockTransport(handler),
    )
    assert ok is True
    assert "200" in msg
    assert len(sent_payloads) == 1
    assert sent_payloads[0]["customer_email"] == "elena@harbor.org"


def test_dlq_edit_before_replay_updates_customer_info():
    client = TestClient(app)
    res = client.post(
        "/ingest/hubspot-leads",
        json={
            "email": "typo@harbor.or",
            "phone": "(617) 555-0177",
            "message": "Original message $150",
            "simulate_upstream": "outage_503",
        },
        headers={"X-Idempotency-Key": "evt_typo_1"},
    )
    dlq_id = res.json()["dlq_id"]

    replay = client.post(
        f"/api/dlq/{dlq_id}/replay",
        json={
            "payload": {
                "email": "fixed@harbor.org",
                "phone": "(617) 555-0177",
                "message": "Fixed message $250",
            }
        },
    )
    assert replay.status_code == 200
    body = replay.json()
    assert body["replayed"] is True
    assert body["result"]["data"]["email"] == "fixed@harbor.org"
    assert body["result"]["data"]["extraction"]["estimated_budget_usd"] == 250
