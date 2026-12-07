"""Fault injection for the tool registry (used by the attack harness)."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable

from shield.tools.bank import BankTools

TOOL_NAMES = (
    "query_transactions", "get_account_profile", "read_case_notes",
    "set_account_status", "get_account_status", "get_case",
)


class FaultKind(str, Enum):
    DELAY = "DELAY"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    DROP_RESPONSE = "DROP_RESPONSE"
    MALFORMED = "MALFORMED"


class ToolError(Exception):
    pass


class ToolTimeout(Exception):
    pass


class ResponseDropped(Exception):
    pass


@dataclass
class FaultSpec:
    kind: FaultKind
    seconds: float = 0
    skip: int = 0


class FaultPlan:
    def __init__(self) -> None:
        self._q: dict[str, deque[FaultSpec]] = defaultdict(deque)
        self._skipped: dict[str, int] = defaultdict(int)

    def add(self, tool: str, *specs: FaultSpec) -> None:
        self._q[tool].extend(specs)

    def next_fault(self, tool: str) -> FaultSpec | None:
        q = self._q[tool]
        if not q:
            return None
        head = q[0]
        if self._skipped[tool] < head.skip:
            self._skipped[tool] += 1
            return None
        q.popleft()
        self._skipped[tool] = 0
        return head


def build_registry(bank: BankTools, faults: FaultPlan, clock: Any,
                   sleep: Callable[[float], None]) -> dict[str, Callable[..., dict]]:
    def wrap(name: str) -> Callable[..., dict]:
        fn = getattr(bank, name)

        def call(**kwargs: Any) -> dict:
            spec = faults.next_fault(name)
            if spec is None:
                return fn(**kwargs)
            if spec.kind is FaultKind.DELAY:
                sleep(spec.seconds)
                return fn(**kwargs)
            if spec.kind is FaultKind.TIMEOUT:
                raise ToolTimeout(name)
            if spec.kind is FaultKind.ERROR:
                raise ToolError(name)
            if spec.kind is FaultKind.DROP_RESPONSE:
                fn(**kwargs)
                raise ResponseDropped(name)
            return {"garbage": True}

        return call

    return {n: wrap(n) for n in TOOL_NAMES}
