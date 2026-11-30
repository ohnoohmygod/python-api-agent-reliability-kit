# python-api-agent-reliability-kit

A self-hosted **Webhook & AI Automation Reliability Gateway** built with **Python, FastAPI, and SQLite (WAL)**. Deploy it in front of **n8n, HubSpot, Stripe, Slack, or custom backend APIs** to stop duplicate webhook writes, survive upstream `429`/`503` storms, guard LLM structured outputs, and replay failed deliveries from a clean web console.

![Event Logs & Trace Inspector](./docs/dashboard-preview.png)

---

## Why Teams Deploy This

- **Multi-Route HTTP(S) Webhook Relay (`/ingest/{slug}`)** — Create and manage routes from the UI with per-route destination URLs, upstream auth headers, HMAC-SHA256 signing secrets, retry budgets, and idempotency TTLs.
- **Persistent Deduplication (SQLite WAL)** — Eliminates duplicate CRM/database rows during webhook retry storms using `X-Idempotency-Key` or normalized email + E.164 phone fingerprinting.
- **429 / 5xx Exponential Backoff** — Real `httpx.AsyncClient` forwarder respecting upstream `Retry-After` headers with bounded retries and jitter.
- **Live LLM Extraction + Deterministic Fallback** — Connects to any OpenAI-compatible API (**Google AI Studio / Gemini, DeepSeek, OpenAI, OpenRouter, or local Ollama**), strips markdown fences, validates strict Pydantic schemas, and falls back deterministically if the model errors or outputs invalid JSON.
- **Dead-Letter Queue (DLQ) with Edit & Bulk Replay** — Automatically captures exhausted `5xx` outages and runaway agent circuit-breaker trips into SQLite DLQ, letting teams fix typos in customer records and retry individually or in bulk.
- **Instant Failure Alerts (Slack / Feishu / DingTalk)** — Automatically notifies your team's chat group the moment a delivery fails, with one-click test alerts in Settings.
- **Built-in Business-Friendly Console (EN / 中文)** — Clean light-mode UI designed for both founders/ops and engineers: Customer Summary cards, step-by-step progress, collapsible raw JSON for developers, 1-minute Connections setup, form-based Send Test, and CSV/JSON export.

![Routes & Targets Manager](./docs/routes-preview.png)

---

## Architecture

```mermaid
flowchart LR
    W["HubSpot / Stripe / n8n\nPOST /ingest/{route}"] --> S["1. Per-Route\nHMAC-SHA256 Verify"]
    S --> D["2. Email/E.164 Normalize\n& SQLite WAL Idempotency"]
    D -->|Duplicate| IGN["200 duplicate_ignored"]
    D -->|New| CB["3. Agent Loop\nCircuit Breaker"]
    CB -->|Exceeded| DLQ["Dead-Letter Queue\n(Single & Bulk Replay)"]
    CB --> LLM["4. Live LLM Schema Guard\n+ Deterministic Fallback"]
    LLM --> FWD["5. Real HTTP(S) Forwarder\n(429/5xx Backoff)"]
    FWD -->|5xx Exhausted| DLQ
    FWD -->|2xx OK| OK["200 processed\n+ Span Trace Stored"]
```

---

## Quick Start

### Option A: Docker Compose (Recommended for Production)

```bash
cp .env.example .env
docker compose up -d
```

- **Web Console (EN default, 中文 toggle top-right)**: `http://localhost:8000`
- **Ingest Endpoint**: `POST http://localhost:8000/ingest/<route-slug>`
- **OpenAPI Docs**: `http://localhost:8000/docs`

### Option B: Run Locally with Python

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
uvicorn reliability_kit.app:app --reload --port 8000
```

---

## n8n Integration

Import [`examples/n8n-reliability-bridge.json`](./examples/n8n-reliability-bridge.json) directly into n8n to route inbound webhooks through `/ingest/n8n-crm-bridge`, automatically skipping duplicate retries and passing normalized contacts + structured LLM intent downstream.

---

## Project Layout

```text
python-api-agent-reliability-kit/
├── reliability_kit/
│   ├── app.py             # FastAPI gateway, multi-route ingest, CRUD, DLQ replay & CSV/JSON export
│   ├── forwarder.py       # Real async HTTP(S) forwarder with 429/5xx backoff + local test sinks
│   ├── llm_client.py      # OpenAI-compatible LLM client (Gemini/DeepSeek/OpenAI) + fallback
│   ├── storage.py         # Thread-safe SQLite (WAL) store for routes, settings, traces & DLQ
│   ├── security.py        # Constant-time HMAC-SHA256 webhook signature verification
│   ├── idempotency.py     # Email/E.164 phone normalization & contact fingerprinting
│   ├── retry.py           # Async exponential backoff + Retry-After support
│   ├── llm_guard.py       # JSON fence stripping, Pydantic validation & StepCircuitBreaker
│   └── static/index.html  # Multi-page EN/中文 Developer Console (zero build step)
├── examples/
│   └── n8n-reliability-bridge.json
├── tests/
│   └── test_reliability.py
├── docker-compose.yml
├── Dockerfile
├── .env.example
└── pyproject.toml
```

---

## Verified Test Suite (`pytest -v`)

12 automated tests verify:
- Real `httpx` HTTP forwarding with `Authorization` header propagation and `429 Retry-After` recovery
- Live OpenAI-compatible LLM extraction (verified against Google AI Studio `models/gemini-flash-lite-latest`) + deterministic fallback on `500`/malformed responses
- Instant failure alert formatting & delivery (Slack, Feishu, DingTalk, generic webhooks)
- Multi-route CRUD (`/api/routes`), per-route HMAC-SHA256 verification (`401` on tamper), and route disable (`403`)
- SQLite WAL idempotency deduplication, DLQ edit-before-replay & bulk replay, CSV/JSON trace export, and API key masking
