# Sync Guard (`python-api-agent-reliability-kit`)

A self-hosted **Workflow Health Monitor & Webhook Reliability Gateway** built with **Python, FastAPI, and SQLite (WAL)**. Deploy it in front of **HubSpot, Stripe, n8n, Slack, or custom backend APIs** to monitor pipeline health, stop duplicate writes, survive `429`/`503` outages, guard LLM structured outputs, and replay failed deliveries from a clean executive dashboard.

![Executive Health Overview](./docs/overview-preview.png)

---

## Key Capabilities

- **Executive Health Overview (`Health Overview / 监控大盘`)** — Real-time delivery success ring, SQL-aggregated metrics, delivery health chart, and per-connection health matrix in a clean light-mode UI (**EN default / 中文 toggle**).
- **Native HubSpot v3, Stripe v1 & Raw JSON Pass-Through (`/ingest/{slug}`)** — Accepts arbitrary JSON objects or HubSpot JSON arrays without dropping fields; verifies `Stripe-Signature` (v1 + replay window), `X-HubSpot-Signature-v3`, or generic HMAC-SHA256.
- **Atomic Deduplication & Fast `202 Accepted` Async Delivery** — SQLite atomic `INSERT OR IGNORE` reservation eliminates concurrent TOCTOU double-writes; returns `202 Accepted` in milliseconds while background workers run retries, optional LLM extraction, and DLQ capture.
- **Production Security Built In** — `ADMIN_API_KEY` protection for `/api/*` and dashboard sign-in, masked route secrets (zero plaintext secret leakage), SSRF protection blocking loopback/private/metadata IPs, LLM key exfiltration guard, and strict demo-mode isolation.
- **Dead-Letter Queue (DLQ) with Edit & Bulk Replay** — Fix customer typos and retry individually or in bulk; refuses silent fallback if the original connection was deleted.
- **Instant Failure Alerts (Slack / Feishu / DingTalk)** — Automatically notifies your team's chat group the moment a delivery fails, with one-click test alerts in Settings.

![Activity & Delivery Details](./docs/dashboard-preview.png)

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
