from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from reliability_kit.app import app, idempotency_store
from reliability_kit.idempotency import normalize_email, normalize_phone_e164
from reliability_kit.llm_guard import (
    LeadExtraction,
    LoopBudgetExceededError,
    StepCircuitBreaker,
    deterministic_lead_fallback,
    parse_structured_output,
)
from reliability_kit.retry import RetryExhaustedError, request_with_backoff


def test_normalization_and_webhook_idempotency():
    idempotency_store._store.clear()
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
