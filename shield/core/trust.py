"""Trust minting context. Only code inside `minting()` may produce TRUSTED labels."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_MINTING: ContextVar[bool] = ContextVar("shield_minting", default=False)


@contextmanager
def minting() -> Iterator[None]:
    token = _MINTING.set(True)
    try:
        yield
    finally:
        _MINTING.reset(token)
