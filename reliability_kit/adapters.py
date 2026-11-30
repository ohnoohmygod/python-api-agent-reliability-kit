from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from reliability_kit.idempotency import (
    build_contact_fingerprint,
    normalize_email,
    normalize_phone_e164,
)


@dataclass
class NormalizedEvent:
    dedupe_key: str
    email: str
    phone_e164: str
    message: str
    event_type: str
    raw_payload: Any


def normalize_incoming_webhook(
    raw_json: Any,
    *,
    raw_body: bytes,
    route_slug: str,
    source_type: str,
    idempotency_header: str | None = None,
) -> list[NormalizedEvent]:
    """Normalize arbitrary JSON (HubSpot array, Stripe nested event, or generic object) without dropping fields."""
    # 1. HubSpot native webhook sends a JSON array of event objects
    if isinstance(raw_json, list):
        events: list[NormalizedEvent] = []
        for idx, item in enumerate(raw_json):
            if not isinstance(item, dict):
                item = {"value": item}
            event_id = item.get("eventId") or item.get("id")
            sub_type = str(item.get("subscriptionType") or item.get("eventType") or "hubspot.event")
            prop_name = str(item.get("propertyName") or "")
            prop_val = str(item.get("propertyValue") or "")
            email = prop_val if "email" in prop_name.lower() else str(item.get("email") or "")
            phone = prop_val if "phone" in prop_name.lower() else str(item.get("phone") or "")
            msg = str(item.get("message") or f"{sub_type}: {prop_name}={prop_val}".strip(": ="))
            body_hash = hashlib.sha256(json.dumps(item, sort_keys=True).encode("utf-8")).hexdigest()[:20]
            dedupe = (
                f"{idempotency_header}:{idx}"
                if idempotency_header
                else (f"{route_slug}:hs:{event_id}" if event_id else f"{route_slug}:sha:{body_hash}")
            )
            events.append(
                NormalizedEvent(
                    dedupe_key=dedupe,
                    email=normalize_email(email),
                    phone_e164=normalize_phone_e164(phone),
                    message=msg,
                    event_type=sub_type,
                    raw_payload=item,
                )
            )
        return events

    if not isinstance(raw_json, dict):
        body_hash = hashlib.sha256(raw_body).hexdigest()[:20]
        return [
            NormalizedEvent(
                dedupe_key=idempotency_header or f"{route_slug}:sha:{body_hash}",
                email="",
                phone_e164="",
                message=str(raw_json)[:300],
                event_type=source_type,
                raw_payload={"value": raw_json},
            )
        ]

    # 2. Native Stripe event: {"id": "evt_...", "type": "invoice.paid", "data": {"object": {...}}}
    if source_type == "stripe_webhook" or (
        isinstance(raw_json.get("id"), str)
        and raw_json["id"].startswith("evt_")
        and isinstance(raw_json.get("data"), dict)
    ):
        obj = raw_json.get("data", {}).get("object", {})
        if not isinstance(obj, dict):
            obj = {}
        billing = obj.get("billing_details") if isinstance(obj.get("billing_details"), dict) else {}
        email = str(
            obj.get("customer_email")
            or obj.get("receipt_email")
            or billing.get("email")
            or raw_json.get("email")
            or ""
        )
        phone = str(obj.get("customer_phone") or billing.get("phone") or raw_json.get("phone") or "")
        ev_type = str(raw_json.get("type") or "stripe.event")
        amount = obj.get("amount_paid") or obj.get("amount") or obj.get("total")
        amount_str = f" (${amount / 100:.2f})" if isinstance(amount, (int, float)) and amount > 0 else ""
        msg = str(raw_json.get("message") or f"Stripe {ev_type}{amount_str}")
        ev_id = raw_json.get("id")
        body_hash = hashlib.sha256(raw_body).hexdigest()[:20]
        dedupe = idempotency_header or (f"{route_slug}:stripe:{ev_id}" if ev_id else f"{route_slug}:sha:{body_hash}")
        return [
            NormalizedEvent(
                dedupe_key=dedupe,
                email=normalize_email(email),
                phone_e164=normalize_phone_e164(phone),
                message=msg,
                event_type=ev_type,
                raw_payload=raw_json,
            )
        ]

    # 3. Generic JSON object (n8n, Typeform, Webflow, custom forms/APIs)
    email = str(raw_json.get("email") or raw_json.get("customer_email") or "")
    phone = str(raw_json.get("phone") or raw_json.get("phone_number") or "")
    message = str(raw_json.get("message") or raw_json.get("text") or raw_json.get("notes") or "")
    ev_id = raw_json.get("event_id") or raw_json.get("eventId") or raw_json.get("id")

    if idempotency_header:
        dedupe = idempotency_header
    elif ev_id:
        dedupe = f"{route_slug}:evt:{ev_id}"
    elif email or phone:
        dedupe = f"{route_slug}:{build_contact_fingerprint(email, phone)}"
    else:
        body_hash = hashlib.sha256(raw_body).hexdigest()[:20]
        dedupe = f"{route_slug}:sha:{body_hash}"

    return [
        NormalizedEvent(
            dedupe_key=dedupe,
            email=normalize_email(email),
            phone_e164=normalize_phone_e164(phone),
            message=message,
            event_type=str(raw_json.get("type") or raw_json.get("event") or source_type),
            raw_payload=raw_json,
        )
    ]
