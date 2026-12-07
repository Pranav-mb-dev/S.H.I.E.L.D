"""Core SQLite database. Later modules register their init_schema(conn) in SCHEMA_INITS."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path

from shield.core import approval, audit_log, blobs, cases, idempotency, orders

# Later tasks extend this tuple by editing this file.
SCHEMA_INITS: tuple[Callable[[sqlite3.Connection], None], ...] = (
    blobs.init_schema,
    audit_log.init_schema,
    cases.init_schema,
    orders.init_schema,
    idempotency.init_schema,
    approval.init_schema,
)


def open_core_db(path: Path) -> sqlite3.Connection:
    # isolation_level=None: autocommit; callers manage transactions explicitly.
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    for init in SCHEMA_INITS:
        init(conn)
    return conn
