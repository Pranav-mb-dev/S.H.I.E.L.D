"""LLM providers for the untrusted agent layer (§13)."""
from __future__ import annotations

from shield.agents.llm.provider import LLMProvider, LLMResult, MeteredProvider
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.policy.loader import ThresholdPolicy

__all__ = ["LLMProvider", "LLMResult", "MeteredProvider", "StubBehaviour", "StubProvider",
           "make_provider"]


def make_provider(kind: str, *, threshold: ThresholdPolicy,
                  behaviour: StubBehaviour | None = None,
                  provider: str | None = None) -> LLMProvider:
    """`provider` (live only) is the ``--provider`` option; see `live.choose_provider`."""
    if kind == "stub":
        return StubProvider(behaviour or StubBehaviour(), threshold)
    if kind == "live":
        # Lazy: the live modules (and what they import on demand) never load in stub mode.
        from shield.agents.llm.live import choose_provider, make_live_provider
        name = choose_provider(provider)
        if name == "groq":
            from shield.agents.llm.groq import make_groq_provider
            return make_groq_provider()
        if name == "claude":
            from shield.agents.llm.claude import make_claude_provider
            return make_claude_provider()
        return make_live_provider(chosen=True) if name else make_live_provider()
    raise ValueError(f"unknown provider kind {kind!r}; expected 'stub' or 'live'")
