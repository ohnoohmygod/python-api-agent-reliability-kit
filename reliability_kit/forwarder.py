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


def _format_outbound_body(destination_url: str, payload: Any, summary: str = "") -> Any:
    """Adapt payload automatically if destination is Slack, Feishu, or DingTalk; otherwise pass raw JSON."""
    lower = destination_url.lower()
    if "hooks.slack.com" in lower:
        return {"text": summary or f"New synced event: {str(payload)[:300]}"}
    if "feishu.cn" in lower or "larksuite.com" in lower:
        return {"msg_type": "text", "content": {"text": summary or str(payload)[:300]}}
    if "dingtalk.com" in lower:
        return {"msgtype": "text", "text": {"content": summary or str(payload)[:300]}}
    return payload


async def forward_to_destination(
    destination_url: str,
    payload: Any,
    *,
    auth_header: str = "",
    max_attempts: int = 3,
    base_delay: float = 0.05,
    max_delay: float = 2.0,
    timeout_seconds: float = 8.0,
    summary_text: str = "",
    simulate_override: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ForwardResult:
    """Forward webhook payload to a real HTTP(S) endpoint (or internal sink in local/demo mode)."""
    attempt_counter = 0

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

    headers = {"Content-Type": "application/json", "User-Agent": "sync-guard/0.4"}
    if auth_header:
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            headers[k.strip()] = v.strip()
        else:
            headers["Authorization"] = auth_header

    outbound = _format_outbound_body(destination_url, payload, summary=summary_text)

    async with httpx.AsyncClient(timeout=timeout_seconds, transport=transport) as client:
        async def real_send() -> httpx.Response:
            nonlocal attempt_counter
            attempt_counter += 1
            return await client.post(destination_url, json=outbound, headers=headers)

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
                detail=f"HTTP {resp.status_code} -> {destination_url} ({attempt_counter} attempt{'s' if attempt_counter > 1 else ''})",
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
        except Exception as exc:
            return ForwardResult(
                ok=False,
                status_code=None,
                retries=max(0, attempt_counter - 1),
                detail=f"Delivery error ({type(exc).__name__}): {exc}",
                target_url=destination_url,
            )
