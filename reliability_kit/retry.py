from __future__ import annotations

import asyncio
import random
from typing import Awaitable, Callable

import httpx


class RetryExhaustedError(RuntimeError):
    """Raised when an upstream HTTP request fails all retry attempts."""


async def request_with_backoff(
    send_fn: Callable[[], Awaitable[httpx.Response]],
    *,
    max_attempts: int = 4,
    base_delay: float = 0.25,
    max_delay: float = 5.0,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> httpx.Response:
    """Execute an async HTTP call with 429/5xx exponential backoff and Retry-After support."""
    last_exc: Exception | None = None
    last_resp: httpx.Response | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            resp = await send_fn()
            if resp.status_code < 400:
                return resp

            if resp.status_code not in (429, 500, 502, 503, 504):
                resp.raise_for_status()

            last_resp = resp
            if attempt == max_attempts:
                break

            retry_after = resp.headers.get("Retry-After")
            if retry_after and retry_after.replace(".", "", 1).isdigit():
                delay = min(float(retry_after), max_delay)
            else:
                delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
                delay += random.uniform(0, delay * 0.2)

            await sleep_fn(delay)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt == max_attempts:
                break
            delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
            await sleep_fn(delay)

    if last_resp is not None:
        raise RetryExhaustedError(
            f"Upstream failed after {max_attempts} attempts (last status={last_resp.status_code})"
        )
    raise RetryExhaustedError(f"Upstream transport failed after {max_attempts} attempts") from last_exc
