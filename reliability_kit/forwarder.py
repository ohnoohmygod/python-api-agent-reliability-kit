from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from reliability_kit.retry import RetryExhaustedError, request_with_backoff


@dataclass
class ForwardResult:
    ok: bool
    status_code: int | None
    retries: int
    detail: str
    target_url: str


async def forward_to_destination(
    destination_url: str,
    payload: dict[str, Any],
    *,
    auth_header: str = "",
    max_attempts: int = 3,
    base_delay: float = 0.05,
    max_delay: float = 2.0,
    timeout_seconds: float = 8.0,
    simulate_override: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ForwardResult:
    """Forward processed webhook payload to a real HTTP(S) endpoint or internal test sink."""
    attempt_counter = 0

    # Built-in internal sinks allow zero-dependency local testing while keeping real HTTP(S) as the primary path.
    is_internal = destination_url.startswith("internal://") or (
        simulate_override in ("rate_limit_429", "outage_503")
    )

    if is_internal:
        mode = simulate_override or destination_url.replace("internal://sink/", "")

        async def internal_send() -> httpx.Response:
            nonlocal attempt_counter
            attempt_counter += 1
            req = httpx.Request("POST", f"https://sink.local/{mode}")
            if mode == "rate_limit_429" and attempt_counter < 3:
                return httpx.Response(429, headers={"Retry-After": "0.02"}, request=req)
            if mode == "outage_503":
                return httpx.Response(503, text="Upstream service unavailable", request=req)
            return httpx.Response(200, json={"delivered": True, "attempt": attempt_counter}, request=req)

        try:
            resp = await request_with_backoff(
                internal_send,
                max_attempts=max_attempts,
                base_delay=0.01,
                max_delay=0.05,
            )
            return ForwardResult(
                ok=True,
                status_code=resp.status_code,
                retries=max(0, attempt_counter - 1),
                detail=f"HTTP {resp.status_code} via {destination_url} ({attempt_counter} attempt{'s' if attempt_counter > 1 else ''})",
                target_url=destination_url,
            )
        except RetryExhaustedError as exc:
            return ForwardResult(
                ok=False,
                status_code=503,
                retries=max(0, attempt_counter - 1),
                detail=str(exc),
                target_url=destination_url,
            )

    # Real HTTP(S) upstream forwarding (n8n, HubSpot, Slack, custom FastAPI/Express endpoint)
    headers = {"Content-Type": "application/json", "User-Agent": "reliability-kit/0.3"}
    if auth_header:
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            headers[k.strip()] = v.strip()
        else:
            headers["Authorization"] = auth_header

    async with httpx.AsyncClient(timeout=timeout_seconds, transport=transport) as client:
        async def real_send() -> httpx.Response:
            nonlocal attempt_counter
            attempt_counter += 1
            return await client.post(destination_url, json=payload, headers=headers)

        try:
            resp = await request_with_backoff(
                real_send,
                max_attempts=max_attempts,
                base_delay=base_delay,
                max_delay=max_delay,
            )
            return ForwardResult(
                ok=True,
                status_code=resp.status_code,
                retries=max(0, attempt_counter - 1),
                detail=f"HTTP {resp.status_code} → {destination_url} ({attempt_counter} attempt{'s' if attempt_counter > 1 else ''})",
                target_url=destination_url,
            )
        except RetryExhaustedError as exc:
            return ForwardResult(
                ok=False,
                status_code=None,
                retries=max(0, attempt_counter - 1),
                detail=str(exc),
                target_url=destination_url,
            )
        except httpx.HTTPStatusError as exc:
            return ForwardResult(
                ok=False,
                status_code=exc.response.status_code,
                retries=max(0, attempt_counter - 1),
                detail=f"Non-retryable HTTP {exc.response.status_code} from {destination_url}",
                target_url=destination_url,
            )
