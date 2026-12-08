"""LLM providers for the untrusted agent layer (§13)."""
from __future__ import annotations

from shield.agents.llm.provider import LLMProvider, LLMResult, MeteredProvider
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.policy.loader import ThresholdPolicy

__all__ = ["LLMProvider", "LLMResult", "MeteredProvider", "StubBehaviour", "StubProvider",
           "make_provider"]


def make_provider(kind: str, *, threshold: ThresholdPolicy,
                  behaviour: StubBehaviour | None = None) -> LLMProvider:
    if kind == "stub":
        return StubProvider(behaviour or StubBehaviour(), threshold)
    if kind == "live":
        # Lazy: the live module (and the SDK it imports on demand) never loads in stub mode.
        from shield.agents.llm.live import make_live_provider
        return make_live_provider()
    raise ValueError(f"unknown provider kind {kind!r}; expected 'stub' or 'live'")
