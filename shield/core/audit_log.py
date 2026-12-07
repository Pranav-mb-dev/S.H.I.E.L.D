"""Append-only, hash-chained, tamper-evident audit log."""
from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any

from shield.core.blobs import BlobCorrupt, BlobMissing, BlobStore
from shield.core.canonical import _iso_z, sha256_hex
from shield.core.clock import Clock
from shield.core.events import EventType
from shield.core.models import LogEntry

GENESIS = "0" * 64
_COLS = "idx, timestamp, event_type, actor, payload_ref, policy_hash, prev_hash, entry_hash"


class AuditWriteError(Exception):
    pass


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS log (
            idx INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            payload_ref TEXT NOT NULL,
            policy_hash TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
        CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
        """
    )


def _hash(index: int, ts: str, event_type: str, actor: str, payload_ref: str,
          policy_hash: str, prev_hash: str) -> str:
    return sha256_hex({
        "index": index, "timestamp": ts, "event_type": event_type, "actor": actor,
        "payload_ref": payload_ref, "policy_hash": policy_hash, "prev_hash": prev_hash,
    })


def _to_entry(r: tuple) -> LogEntry:
    return LogEntry(
        index=r[0], timestamp=datetime.fromisoformat(r[1]), event_type=r[2], actor=r[3],
        payload_ref=r[4], policy_hash=r[5], prev_hash=r[6], entry_hash=r[7],
    )


class AuditLog:
    def __init__(self, conn: sqlite3.Connection, blobs: BlobStore, clock: Clock):
        self._conn = conn
        self._blobs = blobs
        self._clock = clock

    def append(self, event_type: EventType, actor: str, payload: Any, policy_hash: str) -> LogEntry:
        """Write blob + log row in one transaction. Any failure raises AuditWriteError."""
        in_tx = False
        try:
            ts = _iso_z(self._clock.now())
            et = str(EventType(event_type).value)
            self._conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            payload_ref = self._blobs.put_json(payload)
            row = self._conn.execute(
                "SELECT idx, entry_hash FROM log ORDER BY idx DESC LIMIT 1"
            ).fetchone()
            index, prev = (0, GENESIS) if row is None else (row[0] + 1, row[1])
            eh = _hash(index, ts, et, actor, payload_ref, policy_hash, prev)
            self._conn.execute(
                f"INSERT INTO log ({_COLS}) VALUES (?,?,?,?,?,?,?,?)",
                (index, ts, et, actor, payload_ref, policy_hash, prev, eh),
            )
            self._conn.execute("COMMIT")
            in_tx = False
            return _to_entry((index, ts, et, actor, payload_ref, policy_hash, prev, eh))
        except Exception as e:
            if in_tx:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass
            raise AuditWriteError(f"audit append failed: {e}") from e

    def verify_chain(self) -> int | None:
        """First bad index (hash, prev link, or payload blob), or None if intact."""
        prev = GENESIS
        expected = 0
        for idx, ts, et, actor, ref, pol, ph, eh in self._conn.execute(
            f"SELECT {_COLS} FROM log ORDER BY idx"
        ).fetchall():
            if idx != expected or ph != prev or _hash(idx, ts, et, actor, ref, pol, ph) != eh:
                return idx
            try:
                self._blobs.get(ref)
            except (BlobMissing, BlobCorrupt):
                return idx
            prev = eh
            expected += 1
        return None

    def entries(self, event_type: EventType | None = None) -> list[LogEntry]:
        if event_type is None:
            rows = self._conn.execute(f"SELECT {_COLS} FROM log ORDER BY idx").fetchall()
        else:
            rows = self._conn.execute(
                f"SELECT {_COLS} FROM log WHERE event_type = ? ORDER BY idx",
                (str(EventType(event_type).value),),
            ).fetchall()
        return [_to_entry(r) for r in rows]

    def payload(self, entry: LogEntry) -> Any:
        return self._blobs.get_json(entry.payload_ref)
