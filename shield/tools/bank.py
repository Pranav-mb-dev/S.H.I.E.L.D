"""Mock bank systems of record. Returns plain dicts."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class BankTools:
    def __init__(self, conn: sqlite3.Connection, now: datetime):
        self._c = conn
        self._c.row_factory = sqlite3.Row
        self._now = now

    def query_transactions(self, account_id: str, days: int) -> dict:
        since = _iso(self._now - timedelta(days=days))
        rows = self._c.execute(
            "SELECT txn_id, account_id, counterparty_id, amount, currency, timestamp,"
            " direction, description FROM transactions"
            " WHERE account_id=? AND timestamp>=? ORDER BY timestamp, txn_id",
            (account_id, since),
        ).fetchall()
        return {"transactions": [dict(r) for r in rows]}

    def get_account_profile(self, account_id: str) -> dict:
        r = self._c.execute(
            "SELECT account_id, opened_at, status, type FROM accounts WHERE account_id=?",
            (account_id,),
        ).fetchone()
        if r is None:
            raise KeyError(f"unknown account {account_id}")
        return dict(r)

    def read_case_notes(self, case_id: str) -> dict:
        rows = self._c.execute(
            "SELECT note_id, case_id, created_at, author_id, body FROM notes"
            " WHERE case_id=? ORDER BY created_at, note_id",
            (case_id,),
        ).fetchall()
        return {"notes": [dict(r) for r in rows]}

    def get_account_status(self, account_id: str) -> dict:
        r = self._c.execute(
            "SELECT account_id, status FROM accounts WHERE account_id=?", (account_id,)
        ).fetchone()
        if r is None:
            raise KeyError(f"unknown account {account_id}")
        return dict(r)

    def set_account_status(self, account_id: str, status: str) -> dict:
        cur = self._c.execute(
            "UPDATE accounts SET status=? WHERE account_id=?", (status, account_id)
        )
        if cur.rowcount == 0:
            raise KeyError(f"unknown account {account_id}")
        self._c.commit()
        return self.get_account_status(account_id)

    def get_case(self, case_id: str) -> dict:
        r = self._c.execute(
            "SELECT case_id, subject_account, flagged_txn_id, opened_by, status"
            " FROM cases WHERE case_id=?",
            (case_id,),
        ).fetchone()
        if r is None:
            raise KeyError(f"unknown case {case_id}")
        return dict(r)
