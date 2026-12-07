from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FixedClock:
    """Deterministic clock; each now() returns current time then moves by step."""

    def __init__(self, start: datetime, step: timedelta = timedelta(0)):
        if start.tzinfo is None:
            raise ValueError("start must be tz-aware")
        self._t = start.astimezone(timezone.utc)
        self._step = step

    def now(self) -> datetime:
        t = self._t
        self._t = t + self._step
        return t

    def advance(self, seconds: float) -> None:
        self._t += timedelta(seconds=seconds)


class RecordingSleep:
    def __init__(self, clock: FixedClock | None = None):
        self.clock = clock
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        if self.clock is not None:
            self.clock.advance(seconds)
