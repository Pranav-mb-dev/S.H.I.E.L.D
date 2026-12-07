"""Content-addressed blob store keyed by SHA-256."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from shield.core.canonical import canonical_json, sha256_bytes


class BlobMissing(KeyError):
    pass


class BlobCorrupt(Exception):
    pass


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, data BLOB NOT NULL)")


class BlobStore:
    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def put(self, data: bytes) -> str:
        h = sha256_bytes(data)
        self._conn.execute("INSERT OR IGNORE INTO blobs (hash, data) VALUES (?, ?)", (h, data))
        return h

    def get(self, h: str) -> bytes:
        row = self._conn.execute("SELECT data FROM blobs WHERE hash = ?", (h,)).fetchone()
        if row is None:
            raise BlobMissing(h)
        data = bytes(row[0])
        if sha256_bytes(data) != h:
            raise BlobCorrupt(h)
        return data

    def put_json(self, obj: Any) -> str:
        return self.put(canonical_json(obj))

    def get_json(self, h: str) -> Any:
        return json.loads(self.get(h).decode("utf-8"))
