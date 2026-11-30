from __future__ import annotations

import json
import re
from typing import Callable, Literal, TypeVar

from pydantic import BaseModel, Field, ValidationError

T = TypeVar("T", bound=BaseModel)

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.DOTALL)


class LoopBudgetExceededError(RuntimeError):
    """Raised when an agent loop exceeds its maximum allowed step count."""


class LeadExtraction(BaseModel):
    intent: Literal["bug_fix", "integration", "general"] = "general"
    urgency: Literal["high", "normal"] = "normal"
    estimated_budget_usd: int | None = Field(default=None, ge=0)
    used_fallback: bool = False


def strip_json_fences(raw_text: str) -> str:
    cleaned = _CODE_FENCE_RE.sub("", (raw_text or "").strip()).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        return cleaned[start : end + 1]
    return cleaned


def parse_structured_output(
    raw_text: str,
    model_cls: type[T],
    fallback_fn: Callable[[], T],
) -> T:
    """Parse LLM JSON output safely; invoke deterministic fallback on malformed payloads."""
    try:
        payload = json.loads(strip_json_fences(raw_text))
        return model_cls.model_validate(payload)
    except (json.JSONDecodeError, ValidationError, TypeError):
        return fallback_fn()


def deterministic_lead_fallback(message: str) -> LeadExtraction:
    lower = (message or "").lower()
    if any(k in lower for k in ("error", "429", "bug", "timeout", "fix", "broken")):
        intent: Literal["bug_fix", "integration", "general"] = "bug_fix"
    elif any(k in lower for k in ("sync", "webhook", "api", "n8n", "crm")):
        intent = "integration"
    else:
        intent = "general"

    urgency: Literal["high", "normal"] = (
        "high" if any(k in lower for k in ("urgent", "asap", "every hour", "down")) else "normal"
    )
    m = re.search(r"\$\s*(\d{2,5})", message or "")
    budget = int(m.group(1)) if m else None
    return LeadExtraction(
        intent=intent,
        urgency=urgency,
        estimated_budget_usd=budget,
        used_fallback=True,
    )


class StepCircuitBreaker:
    """Prevents infinite tool-call loops in LLM agent graphs."""

    def __init__(self, max_steps: int = 8) -> None:
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        self.max_steps = max_steps
        self.steps = 0

    def tick(self, step_name: str = "") -> int:
        self.steps += 1
        if self.steps > self.max_steps:
            raise LoopBudgetExceededError(
                f"Agent exceeded max_steps={self.max_steps} at step '{step_name}'"
            )
        return self.steps
