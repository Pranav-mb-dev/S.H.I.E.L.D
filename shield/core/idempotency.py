"""Idempotency store: at most one execution of a data-changing action (FR-73..76, I5)."""
from __future__ import annotations

import sqlite3
import unicodedata
from datetime import datetime
from enum import Enum

from shield.core.canonical import _iso_z, sha256_hex
from shield.core.clock import Clock
from shield.core.models import ActionType, IdemState, IdempotencyRecord

HYPHENS = "‐‑‒–—―−﹘﹣－"
_ORDER = {IdemState.INTENT: 0, IdemState.EXECUTED: 1, IdemState.CONFIRMED: 2}


class ClaimResult(str, Enum):
    CLAIMED = "CLAIMED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"


def canonical_target(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    for h in HYPHENS:
        s = s.replace(h, "-")
    return s.strip().upper()


def idem_key(case_id: str, action: ActionType, target: str) -> str:
    return sha256_hex([case_id, action.value, canonical_target(target)])


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS idempotency (
            key TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, state TEXT NOT NULL,
            case_id TEXT NOT NULL, created_at TEXT NOT NULL, confirmed_at TEXT
        );
        """
    )


class IdempotencyStore:
    def __init__(self, conn: sqlite3.Connection, clock: Clock) -> None:
        self._conn = conn
        self._clock = clock

    def get(self, key: str) -> IdempotencyRecord | None:
        r = self._conn.execute(
            "SELECT key, payload_hash, state, case_id, created_at, confirmed_at "
            "FROM idempotency WHERE key=?", (key,)).fetchone()
        if r is None:
            return None
        return IdempotencyRecord(
            key=r[0], payload_hash=r[1], state=IdemState(r[2]), case_id=r[3],
            created_at=datetime.fromisoformat(r[4]),
            confirmed_at=datetime.fromisoformat(r[5]) if r[5] else None)

    def claim_intent(self, key: str, payload_hash: str, case_id: str) -> ClaimResult:
        try:
            self._conn.execute(
                "INSERT INTO idempotency (key, payload_hash, state, case_id, created_at) "
                "VALUES (?,?,?,?,?)",
                (key, payload_hash, IdemState.INTENT.value, case_id, _iso_z(self._clock.now())))
            return ClaimResult.CLAIMED
        except sqlite3.IntegrityError:
            rec = self.get(key)
            if rec is not None and rec.payload_hash == payload_hash:
                return ClaimResult.DUPLICATE
            return ClaimResult.CONFLICT

    def advance(self, key: str, state: IdemState) -> None:
        rec = self.get(key)
        if rec is None:
            raise KeyError(key)
        if state is rec.state:
            return
        if _ORDER[state] < _ORDER[rec.state]:
            raise ValueError(f"backward transition {rec.state.value} -> {state.value}")
        confirmed = _iso_z(self._clock.now()) if state is IdemState.CONFIRMED else None
        # Conditional UPDATE: only moves forward even under concurrent advances.
        allowed = [s.value for s in IdemState if _ORDER[s] < _ORDER[state]]
        self._conn.execute(
            f"UPDATE idempotency SET state=?, confirmed_at=COALESCE(?, confirmed_at) "
            f"WHERE key=? AND state IN ({','.join('?' * len(allowed))})",
            (state.value, confirmed, key, *allowed))

    def writes_for_case(self, case_id: str) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM idempotency WHERE case_id=? AND state IN (?,?)",
            (case_id, IdemState.EXECUTED.value, IdemState.CONFIRMED.value)).fetchone()[0]
