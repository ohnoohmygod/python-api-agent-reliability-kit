from __future__ import annotations

from dataclasses import dataclass

import httpx

from reliability_kit.llm_guard import (
    LeadExtraction,
    deterministic_lead_fallback,
    parse_structured_output,
)

SYSTEM_PROMPT = (
    "Extract lead intent from the incoming webhook message and return ONLY valid JSON "
    'matching {"intent": "bug_fix"|"integration"|"general", '
    '"urgency": "high"|"normal", "estimated_budget_usd": integer|null}.'
)


@dataclass
class LLMExtractionResult:
    extraction: LeadExtraction
    mode: str  # "live_llm" | "mock_payload" | "deterministic_fallback"
    detail: str


async def extract_lead_structured(
    message: str,
    *,
    base_url: str = "",
    api_key: str = "",
    model: str = "gpt-4o-mini",
    timeout_seconds: float = 10.0,
    mock_llm_raw: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> LLMExtractionResult:
    """Call an OpenAI-compatible Chat Completions endpoint if configured; fall back safely on error."""
    if mock_llm_raw is not None:
        ext = parse_structured_output(
            mock_llm_raw,
            LeadExtraction,
            fallback_fn=lambda: deterministic_lead_fallback(message),
        )
        mode = "deterministic_fallback" if ext.used_fallback else "mock_payload"
        detail = f"mode={mode} · intent={ext.intent} · urgency={ext.urgency}"
        return LLMExtractionResult(extraction=ext, mode=mode, detail=detail)

    if api_key and base_url:
        endpoint = f"{base_url.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": message},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds, transport=transport) as client:
                resp = await client.post(endpoint, headers=headers, json=body)
                resp.raise_for_status()
                data = resp.json()
                raw_content = data["choices"][0]["message"]["content"]
            ext = parse_structured_output(
                raw_content,
                LeadExtraction,
                fallback_fn=lambda: deterministic_lead_fallback(message),
            )
            mode = "deterministic_fallback" if ext.used_fallback else "live_llm"
            detail = f"model={model} · mode={mode} · intent={ext.intent}"
            return LLMExtractionResult(extraction=ext, mode=mode, detail=detail)
        except Exception as exc:
            ext = deterministic_lead_fallback(message)
            return LLMExtractionResult(
                extraction=ext,
                mode="deterministic_fallback",
                detail=f"llm_error={type(exc).__name__} -> deterministic fallback (intent={ext.intent})",
            )

    ext = deterministic_lead_fallback(message)
    return LLMExtractionResult(
        extraction=ext,
        mode="deterministic_fallback",
        detail=f"no_api_key · deterministic rules (intent={ext.intent}, urgency={ext.urgency})",
    )


async def test_llm_connection(
    *,
    base_url: str,
    api_key: str,
    model: str,
    timeout_seconds: float = 8.0,
) -> tuple[bool, str]:
    if not api_key or not base_url:
        return False, "Missing LLM_BASE_URL or LLM_API_KEY"
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.post(
                endpoint,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "max_tokens": 12,
                    "messages": [{"role": "user", "content": "Reply with OK"}],
                },
            )
            if resp.status_code >= 400:
                return False, f"HTTP {resp.status_code}: {resp.text[:160]}"
            return True, f"Connected to {model} (HTTP {resp.status_code})"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
