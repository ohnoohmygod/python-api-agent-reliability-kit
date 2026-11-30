# python-api-agent-reliability-kit

A production-oriented **Python & FastAPI** reliability layer and live observability console addressing the most common failure modes in **CRM/webhook integrations, n8n/Make pipelines, and LLM agent workflows**.

![Reliability Ops Console](./docs/dashboard-preview.png)

> **Zero external keys required**: Runs locally out of the box with **SQLite (WAL mode)** persistence, an interactive **Fault Injection & Webhook Simulator**, span-level trace waterfalls, and one-click **Dead-Letter Queue (DLQ) replay**.

---

## Core Engineering Primitives

1. **HMAC-SHA256 Webhook Verification (`reliability_kit/security.py`)**
   - Constant-time signature verification (`hmac.compare_digest`) matching Stripe, HubSpot, and n8n webhook signing patterns.
2. **Persistent Idempotency & Contact Normalization (`reliability_kit/idempotency.py`, `storage.py`)**
   - Prevents duplicate CRM/database writes during webhook retry storms via SQLite WAL TTL keys, email canonicalization, and E.164 phone fingerprinting.
3. **429 / 5xx Exponential Backoff Client (`reliability_kit/retry.py`)**
   - Async `httpx` retry wrapper respecting upstream `Retry-After` headers with bounded exponential backoff and jitter.
4. **LLM Structured-Output Guardrail & Loop Circuit Breaker (`reliability_kit/llm_guard.py`)**
   - Strips markdown code fences (` ```json `), validates strict Pydantic schemas, falls back deterministically on malformed LLM responses, and halts runaway agent tool loops when `max_steps` is exceeded.
5. **Dead-Letter Queue (DLQ) & Live Observability Console (`reliability_kit/app.py`, `static/index.html`)**
   - Automatically captures events exhausted by upstream `503` outages or circuit-breaker trips into SQLite DLQ with one-click replay (`POST /api/dlq/{dlq_id}/replay`) and per-span execution timing.

---

## Architecture

```mermaid
flowchart LR
    W["Incoming Webhook\n(HubSpot / Stripe / n8n)"] --> S["1. HMAC-SHA256\nVerify"]
    S --> D["2. Email/E.164 Normalize\n& SQLite Idempotency"]
    D -->|Duplicate| IGN["200 duplicate_ignored"]
    D -->|New| CB["3. Agent Loop\nCircuit Breaker"]
    CB -->|Exceeded| DLQ["Dead-Letter Queue\n(SQLite + Replay API)"]
    CB --> LLM["4. LLM Schema Guard\n+ Deterministic Fallback"]
    LLM --> CRM["5. Upstream CRM Sync\n(429/5xx Backoff)"]
    CRM -->|5xx Exhausted| DLQ
    CRM -->|200 OK| OK["200 processed\n+ Span Trace Stored"]
```

---

## Project Layout

```text
python-api-agent-reliability-kit/
├── reliability_kit/
│   ├── app.py             # FastAPI service, pipeline orchestration, DLQ replay & dashboard
│   ├── storage.py         # Thread-safe SQLite (WAL) store for idempotency, traces & DLQ
│   ├── security.py        # Constant-time HMAC-SHA256 webhook signature verification
│   ├── idempotency.py     # Email/E.164 phone normalization & contact fingerprinting
│   ├── retry.py           # Async exponential backoff + Retry-After support
│   ├── llm_guard.py       # JSON fence stripping, Pydantic validation & StepCircuitBreaker
│   └── static/index.html  # Live dark-mode Reliability Ops Dashboard (zero build step)
├── tests/
│   └── test_reliability.py
├── docs/
│   └── dashboard-preview.png
├── Dockerfile
└── pyproject.toml
```

---

## Quick Start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

### Run the Live Service & Ops Console

```bash
uvicorn reliability_kit.app:app --reload --port 8000
```

Open **`http://127.0.0.1:8000/`** in your browser to use the **Reliability Ops Console** (automatically seeds 6 realistic scenarios on first boot — Happy Path, Duplicate Retry Storm, Corrupted Claude JSON Fallback, Upstream 429 Backoff, Upstream 503 → DLQ, and Agent Loop Circuit Breaker).

Interactive API docs are available at **`http://127.0.0.1:8000/docs`**.

---

## Verified Test Coverage (`pytest -v`)

- **Idempotency & Deduplication**: Duplicate webhook deliveries with identical `X-Idempotency-Key` or normalized contact fingerprints return `duplicate_ignored`.
- **HMAC-SHA256 Auth**: Missing or tampered `X-Webhook-Signature` headers return `401 Unauthorized` when `WEBHOOK_SIGNING_SECRET` is configured.
- **429 Backoff**: Upstream `429 Too Many Requests` with `Retry-After` recovers within bounded retries.
- **503 → DLQ → Replay**: Exhausted upstream outages route cleanly into SQLite DLQ and recover on `POST /api/dlq/{dlq_id}/replay`.
- **LLM Guardrails & Circuit Breaker**: Markdown-fenced JSON parses cleanly, malformed text triggers deterministic fallback, and runaway agent loops trip `LoopBudgetExceededError`.
