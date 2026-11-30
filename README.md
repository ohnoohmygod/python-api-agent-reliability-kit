# python-api-agent-reliability-kit

A lightweight, production-focused Python & FastAPI reference implementation addressing the three most common failure modes in API integrations, webhook pipelines, and LLM agent workflows:

1. **Webhook Idempotency & Deduplication** — Prevents duplicate CRM/database writes when upstream webhooks (Stripe, HubSpot, n8n, Make) retry on timeout, using payload fingerprinting plus email/E.164 phone normalization.
2. **429 / 5xx Exponential Backoff Client** — Handles upstream rate limits (`Retry-After` header aware) and transient network timeouts without crashing batch jobs.
3. **LLM Structured-Output Guardrail & Loop Breaker** — Strips markdown code fences, enforces strict Pydantic schemas, caps retry/loop budgets, and falls back deterministically when a model returns malformed output.

> **Note:** This is a standalone **reference implementation** designed to run locally with zero paid API keys required.

---

## Project Layout

```text
python-api-agent-reliability-kit/
├── reliability_kit/
│   ├── __init__.py
│   ├── idempotency.py   # TTL idempotency store + email/E.164 phone normalization
│   ├── retry.py         # Async exponential backoff + Retry-After support
│   ├── llm_guard.py     # JSON fence stripping, Pydantic validation, loop circuit breaker
│   └── app.py           # FastAPI webhook endpoint wiring all three layers
├── tests/
│   └── test_reliability.py
├── Dockerfile
└── pyproject.toml
```

---

## Quick Start (3 Commands)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

### Run the FastAPI Service Locally

```bash
uvicorn reliability_kit.app:app --reload --port 8000
```

Send a sample webhook (sending the same payload twice returns `status: "duplicate_ignored"`):

```bash
curl -X POST http://127.0.0.1:8000/webhooks/lead \
  -H "Content-Type: application/json" \
  -H "X-Idempotency-Key: evt_1001" \
  -d '{
    "email": "Alex@Example.com ",
    "phone": "(415) 555-0199",
    "message": "Our n8n HubSpot sync hits 429 errors every hour, budget $250"
  }'
```

---

## What the Test Suite Verifies

- Duplicate webhook deliveries with the same `X-Idempotency-Key` or normalized contact identity are safely ignored.
- Upstream `429 Too Many Requests` responses with `Retry-After` recover cleanly within bounded attempts.
- Markdown-wrapped LLM responses (` ```json ... ``` `) parse cleanly into validated Pydantic models.
- Malformed LLM outputs trigger deterministic rule-based fallback instead of crashing the pipeline.
- Agent tool loops terminate immediately when `max_steps` is exceeded.
