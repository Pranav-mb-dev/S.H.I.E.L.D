"""Reserve-then-reconcile budget ledger, per actor and global (FR-41)."""
from __future__ import annotations

import threading
from typing import Literal

from pydantic import BaseModel, ConfigDict

from shield.core.clock import Clock
from shield.core.models import Budget

GLOBAL = "__global__"
Dimension = Literal["calls", "tokens", "seconds"]


class BudgetExhausted(Exception):
    def __init__(self, actor: str, dimension: Dimension):
        super().__init__(f"budget exhausted: {actor} {dimension}")
        self.actor = actor
        self.dimension: Dimension = dimension


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Reservation(_M):
    actor: str
    calls: int
    tokens: int
    rid: int = 0


class Usage(_M):
    calls: int
    tokens: int
    seconds: float


class _Account:
    def __init__(self, budget: Budget, start):
        self.budget = budget
        self.start = start
        self.calls = 0
        self.tokens = 0  # used + reserved


class BudgetLedger:
    def __init__(self, global_budget: Budget, clock: Clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._accounts = {GLOBAL: _Account(global_budget, clock.now())}
        self._open: set[int] = set()
        self._next_id = 0

    def open_account(self, actor: str, budget: Budget) -> None:
        with self._lock:
            self._accounts[actor] = _Account(budget, self._clock.now())

    def _seconds(self, acct: _Account) -> float:
        return (self._clock.now() - acct.start).total_seconds()

    def reserve(self, actor: str, calls: int = 0, tokens: int = 0) -> Reservation:
        with self._lock:
            if actor not in self._accounts:
                raise KeyError(actor)
            accts = [(actor, self._accounts[actor])]
            if actor != GLOBAL:
                accts.append((GLOBAL, self._accounts[GLOBAL]))
            for name, a in accts:
                if a.calls + calls > a.budget.calls:
                    raise BudgetExhausted(name, "calls")
                if a.tokens + tokens > a.budget.tokens:
                    raise BudgetExhausted(name, "tokens")
                if self._seconds(a) > a.budget.seconds:
                    raise BudgetExhausted(name, "seconds")
            for _, a in accts:
                a.calls += calls
                a.tokens += tokens
            self._next_id += 1
            self._open.add(self._next_id)
            return Reservation(actor=actor, calls=calls, tokens=tokens, rid=self._next_id)

    def _settle(self, r: Reservation) -> None:
        if r.rid not in self._open:
            raise ValueError("reservation already settled or unknown")
        self._open.discard(r.rid)

    def reconcile(self, r: Reservation, actual_tokens: int) -> None:
        with self._lock:
            self._settle(r)
            for a in self._affected(r):
                a.tokens += actual_tokens - r.tokens

    def release(self, r: Reservation) -> None:
        with self._lock:
            self._settle(r)
            for a in self._affected(r):
                a.calls -= r.calls
                a.tokens -= r.tokens

    def _affected(self, r: Reservation):
        accts = [self._accounts[r.actor]]
        if r.actor != GLOBAL:
            accts.append(self._accounts[GLOBAL])
        return accts

    def usage(self, actor: str) -> Usage:
        with self._lock:
            a = self._accounts[actor]
            return Usage(calls=a.calls, tokens=a.tokens, seconds=self._seconds(a))

    def remaining(self, actor: str) -> Usage:
        with self._lock:
            a = self._accounts[actor]
            return Usage(
                calls=max(0, a.budget.calls - a.calls),
                tokens=max(0, a.budget.tokens - a.tokens),
                seconds=max(0.0, a.budget.seconds - self._seconds(a)),
            )

    def limits(self, actor: str) -> Budget:
        with self._lock:
            return self._accounts[actor].budget
