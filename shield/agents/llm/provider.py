"""LLM provider interface and the budget-metered wrapper (§13, FR-40, decision 15).

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`.
"""
from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from shield.core.budget import BudgetLedger
from shield.core.canonical import canonical_json


@dataclass(frozen=True)
class LLMResult:
    """One structured completion. `data` is the JSON object the model returned."""
    data: dict = field(hash=False)
    input_tokens: int
    output_tokens: int
    # Live providers only: seconds for the answered request, without retries and waits.
    latency_s: float | None = field(default=None, compare=False)


class LLMProvider(Protocol):
    """Structured completion, at temperature 0 where the model allows it. `max_tokens` caps
    output tokens."""

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int) -> LLMResult: ...


def estimate_input_tokens(messages: Any) -> int:
    return math.ceil(len(canonical_json(messages)) / 4)


def _tokens(v: Any) -> int | None:
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return max(0, v)


class MeteredProvider:
    """Reserve-before-call metering on one ledger account (decision 15).

    Before each call: `reserve(actor, calls=1, tokens=estimate + max_tokens)`; a failed
    reserve raises `BudgetExhausted` and the inner provider is never invoked. After the
    call the reservation is reconciled with the reported (clamped) usage, overage
    included, and `on_call(actor, total)` is reported. If the inner provider raises, the
    reservation is consumed at its estimate (conservative) and the error re-raised.
    """

    def __init__(self, inner: LLMProvider, ledger: BudgetLedger, actor: str, max_tokens: int,
                 on_call: Callable[[str, int], None]):
        self._inner = inner
        self._ledger = ledger
        self._actor = actor
        self._max_tokens = max_tokens
        self._on_call = on_call

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int | None = None) -> LLMResult:
        cap = self._max_tokens if max_tokens is None else min(max_tokens, self._max_tokens)
        estimate = estimate_input_tokens(messages) + cap
        r = self._ledger.reserve(self._actor, calls=1, tokens=estimate)
        try:
            result = self._inner.complete_structured(messages, schema, cap)
        except BaseException:
            self._ledger.reconcile(r, estimate)
            raise
        inp, out = _tokens(getattr(result, "input_tokens", None)), \
            _tokens(getattr(result, "output_tokens", None))
        total = estimate if inp is None or out is None else inp + out
        self._ledger.reconcile(r, total)
        self._on_call(self._actor, total)
        return result
