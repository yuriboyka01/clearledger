"""Provider-reported LLM usage and USD estimates for ClearLedger runs."""

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import os


# Standard text rates per million tokens. Custom models can supply their own rates.
# https://console.groq.com/docs/model/openai/gpt-oss-120b
# https://ai.google.dev/gemini-api/docs/pricing
RATES = {
    ("groq", "openai/gpt-oss-120b"): ("0.15", "0.60", "0.075"),
    ("gemini", "gemini-2.5-flash"): ("0.30", "2.50", "0.03"),
}


def _rate(env_name: str, default: str | None) -> Decimal | None:
    value = os.getenv(env_name, default)
    if value is None:
        return None
    try:
        rate = Decimal(value)
    except InvalidOperation:
        return None
    return rate if rate.is_finite() and rate >= 0 else None


@dataclass(frozen=True)
class TokenUsage:
    provider: str
    model: str
    prompt: int | None
    completion: int | None
    cached: int = 0

    def estimate(self) -> Decimal | None:
        if self.prompt is None or self.completion is None:
            return None
        input_default, output_default, cached_default = RATES.get(
            (self.provider, self.model), (None, None, None)
        )
        prefix = self.provider.upper()
        input_rate = _rate(f"{prefix}_INPUT_USD_PER_MTOK", input_default)
        output_rate = _rate(f"{prefix}_OUTPUT_USD_PER_MTOK", output_default)
        cached_rate = _rate(f"{prefix}_CACHED_INPUT_USD_PER_MTOK", cached_default)
        if input_rate is None or output_rate is None:
            return None
        cached = min(self.prompt, self.cached)
        return (
            (self.prompt - cached) * input_rate
            + cached * (cached_rate if cached_rate is not None else input_rate)
            + self.completion * output_rate
        ) / 1_000_000


def token_count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


@dataclass
class RunTelemetry:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost: Decimal = Decimal(0)
    usage_complete: bool = True
    cost_known: bool = True

    def record(self, usage: TokenUsage | None) -> None:
        if usage is None or usage.prompt is None or usage.completion is None:
            self.usage_complete = False
        if usage is not None:
            self.prompt_tokens += usage.prompt or 0
            self.completion_tokens += usage.completion or 0
        cost = usage.estimate() if usage is not None else None
        if cost is None:
            self.cost_known = False
        else:
            self.estimated_cost += cost

    def snapshot(self) -> dict:
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "tokens_used": self.prompt_tokens + self.completion_tokens,
            "estimated_cost_usd": float(self.estimated_cost) if self.cost_known else None,
            "usage_complete": self.usage_complete,
        }
