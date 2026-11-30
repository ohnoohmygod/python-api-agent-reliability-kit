from __future__ import annotations

from typing import Any

import httpx


def build_alert_payload(
    webhook_url: str,
    *,
    title: str,
    route_slug: str,
    customer_email: str,
    reason: str,
    dlq_id: str,
) -> dict[str, Any]:
    """Build a compatible JSON payload for Slack, Feishu/Lark, DingTalk, or generic webhooks."""
    summary = (
        f"[{title}] Connection: {route_slug} | Customer: {customer_email or 'unknown'} | "
        f"Reason: {reason} | Item: {dlq_id}"
    )
    lower = webhook_url.lower()
    if "feishu.cn" in lower or "larksuite.com" in lower:
        return {
            "msg_type": "text",
            "content": {"text": f"⚠️ {summary}\nOpen Sync Guard → Needs Retry to resend in 1 click."},
        }
    if "dingtalk.com" in lower:
        return {
            "msgtype": "text",
            "text": {"content": f"⚠️ {summary}"},
        }
    # Slack / Mattermost / Discord-compatible / Generic JSON
    return {
        "text": f":warning: *{title}*\n• *Connection:* `{route_slug}`\n• *Customer:* `{customer_email or 'unknown'}`\n• *Reason:* {reason}\n• *Saved Item:* `{dlq_id}` (Ready to retry in Sync Guard)",
        "event": "sync_guard_failure",
        "route_slug": route_slug,
        "customer_email": customer_email,
        "reason": reason,
        "dlq_id": dlq_id,
    }


async def send_failure_alert(
    webhook_url: str,
    *,
    title: str,
    route_slug: str,
    customer_email: str,
    reason: str,
    dlq_id: str,
    timeout_seconds: float = 5.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[bool, str]:
    """Send a non-blocking alert notification to Slack, Feishu, DingTalk, or any HTTP webhook."""
    url = (webhook_url or "").strip()
    if not url:
        return False, "not_configured"
    payload = build_alert_payload(
        url,
        title=title,
        route_slug=route_slug,
        customer_email=customer_email,
        reason=reason,
        dlq_id=dlq_id,
    )
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds, transport=transport) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code >= 400:
                return False, f"HTTP {resp.status_code}"
            return True, f"Alert sent (HTTP {resp.status_code})"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
