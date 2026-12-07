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
        raise ValueError("live provider is not available in this build yet; use 'stub'")
    raise ValueError(f"unknown provider kind {kind!r}; expected 'stub'")
