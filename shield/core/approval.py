"""Approval store: hash-bound, single-use, expiring human approvals (FR-77, FR-80)."""
from __future__ import annotations

import sqlite3
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timedelta

from shield.core.audit_log import AuditLog
from shield.core.canonical import _iso_z
from shield.core.clock import Clock
from shield.core.events import EventType
from shield.core.models import Approval
from shield.core.pins import verify_pin
from shield.core.stop_reasons import StopReason


class ApprovalError(Exception):
    def __init__(self, stop_reason: StopReason, detail: str) -> None:
        super().__init__(f"{stop_reason.value}: {detail}")
        self.stop_reason = stop_reason
        self.detail = detail


class SelfApprovalError(ApprovalError):
    def __init__(self, detail: str = "self-approval") -> None:
        super().__init__(StopReason.DENIED, detail)


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS approvals (
            action_hash TEXT PRIMARY KEY, case_id TEXT NOT NULL,
            requested_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            decision TEXT, approver_id TEXT, decided_at TEXT,
            consumed INTEGER NOT NULL DEFAULT 0
        );
        """
    )


_COLS = "action_hash, case_id, requested_at, expires_at, decision, approver_id, decided_at, consumed"


_MAX_ACTOR = 64


def _safe_actor(claimed: object) -> str:
    """A claimed (possibly hostile) approver id made safe to log: control and format
    characters removed, capped at 64 characters."""
    text = "".join(ch for ch in str(claimed) if not unicodedata.category(ch).startswith("C"))
    return text[:_MAX_ACTOR] or "?"


class ApprovalStore:
    """`approvers` maps approver id -> stored PIN hash (policy.yaml `approvers`). An id not
    in it cannot approve or reject anything (fail closed)."""

    def __init__(self, conn: sqlite3.Connection, log: AuditLog, clock: Clock,
                 policy_hash: str, approvers: Mapping[str, str]) -> None:
        self._conn = conn
        self._log = log
        self._clock = clock
        self._ph = policy_hash
        self._approvers = dict(approvers)

    def _row(self, action_hash: str):
        return self._conn.execute(
            f"SELECT {_COLS} FROM approvals WHERE action_hash=?", (action_hash,)).fetchone()

    def _deny(self, case_id: str, reason: StopReason, detail: str, action_hash: str,
              actor: str = "approval-store", self_approval: bool = False) -> ApprovalError:
        """Log a DENIAL (raises AuditWriteError if that fails) and return the error to raise."""
        self._log.append(
            EventType.DENIAL, actor,
            {"case_id": case_id, "stop_reason": reason.value, "detail": detail,
             "action_hash": action_hash}, self._ph)
        return SelfApprovalError(detail) if self_approval else ApprovalError(reason, detail)

    def request(self, case_id: str, action_hash: str, ttl_seconds: int) -> None:
        if self._row(action_hash) is not None:
            raise ValueError(f"approval already requested for {action_hash}")
        now = self._clock.now()
        expires = now + timedelta(seconds=ttl_seconds)
        self._log.append(
            EventType.APPROVAL_REQUESTED, "executor",
            {"case_id": case_id, "action_hash": action_hash, "ttl_seconds": ttl_seconds},
            self._ph)
        try:
            self._conn.execute(
                "INSERT INTO approvals (action_hash, case_id, requested_at, expires_at, consumed) "
                "VALUES (?,?,?,?,0)", (action_hash, case_id, _iso_z(now), _iso_z(expires)))
        except sqlite3.IntegrityError:
            raise ValueError(f"approval already requested for {action_hash}") from None

    def status(self, action_hash: str) -> str | None:
        """Read-only: None (never requested), PENDING, APPROVED, REJECTED, CANCELLED, EXPIRED
        or CONSUMED."""
        row = self._row(action_hash)
        if row is None:
            return None
        if row[7]:
            return "CONSUMED"
        if row[4] in ("REJECTED", "CANCELLED"):
            return row[4]
        if self._clock.now() >= datetime.fromisoformat(row[3]):
            return "EXPIRED"
        return "APPROVED" if row[4] == "APPROVED" else "PENDING"

    def pending(self, case_id: str) -> str | None:
        now = self._clock.now()
        rows = self._conn.execute(
            "SELECT action_hash, expires_at FROM approvals WHERE case_id=? AND decision IS NULL "
            "ORDER BY julianday(requested_at) DESC, rowid DESC", (case_id,)).fetchall()
        for h, exp in rows:
            if now < datetime.fromisoformat(exp):
                return h
        return None

    def cancel_open(self, case_id: str, stop_reason: StopReason) -> list[str]:
        """Settle every undecided approval of the case as CANCELLED (no human decided).

        Used when a case ends in a status other than AWAITING_APPROVAL, or its approval
        expired: afterwards `pending(case_id)` is None and the hash can never be approved or
        consumed. Each cancellation is logged (event REJECTED, reason CANCELLED) before the
        row changes; if the log write fails it raises and the row is left as it was.
        """
        rows = self._conn.execute(
            "SELECT action_hash FROM approvals WHERE case_id=? AND decision IS NULL "
            "ORDER BY rowid", (case_id,)).fetchall()
        done: list[str] = []
        for (h,) in rows:
            self._log.append(
                EventType.REJECTED, "system",
                {"case_id": case_id, "action_hash": h, "reason": "CANCELLED",
                 "stop_reason": StopReason(stop_reason).value}, self._ph)
            cur = self._conn.execute(
                "UPDATE approvals SET decision='CANCELLED', decided_at=? "
                "WHERE action_hash=? AND decision IS NULL", (_iso_z(self._clock.now()), h))
            if cur.rowcount == 1:
                done.append(h)
        return done

    def check_approver(self, case_id: str, action_hash: str, approver_id: str,
                       case_opener: str, pin: str) -> None:
        """Authenticate the approver, then refuse the case opener (FR-80).

        Order: identity (id known to the policy), then PIN, then not the case opener. Each
        refusal logs a DENIAL (actor = the claimed id) before raising; the PIN and its hash
        are never logged. A demo-level check: no lockout, no rate limit, no identity provider.
        """
        stored = self._approvers.get(approver_id) if isinstance(approver_id, str) else None
        if stored is None:
            raise self._deny(case_id, StopReason.DENIED, "unknown approver", action_hash,
                             actor=_safe_actor(approver_id))
        if not verify_pin(pin, stored):
            raise self._deny(case_id, StopReason.DENIED, "wrong PIN", action_hash,
                             actor=approver_id)
        if approver_id == case_opener:
            raise self._deny(case_id, StopReason.DENIED, "self-approval", action_hash,
                             actor=approver_id, self_approval=True)

    def decide(self, case_id: str, action_hash: str, approver_id: str, approve: bool,
               case_opener: str, pin: str) -> Approval:
        """Record an approval or rejection. The PIN is required for both; approver checks
        (`check_approver`) run before the state checks."""
        self.check_approver(case_id, action_hash, approver_id, case_opener, pin)
        row = self._row(action_hash)
        if row is None or row[1] != case_id:
            raise self._deny(case_id, StopReason.APPROVAL_MISMATCH, "unknown action hash",
                             action_hash, actor=approver_id)
        if row[4] is not None:
            raise self._deny(case_id, StopReason.APPROVAL_MISMATCH, "already decided",
                             action_hash, actor=approver_id)
        now = self._clock.now()
        expires = datetime.fromisoformat(row[3])
        if now >= expires:
            raise self._deny(case_id, StopReason.APPROVAL_EXPIRED, "expired", action_hash,
                             actor=approver_id)
        decision = "APPROVED" if approve else "REJECTED"
        # Log before the state change; if the log write fails nothing changes.
        self._log.append(
            EventType.APPROVED if approve else EventType.REJECTED, approver_id,
            {"case_id": case_id, "action_hash": action_hash}, self._ph)
        cur = self._conn.execute(
            "UPDATE approvals SET decision=?, approver_id=?, decided_at=? "
            "WHERE action_hash=? AND decision IS NULL",
            (decision, approver_id, _iso_z(now), action_hash))
        if cur.rowcount == 0:
            raise self._deny(case_id, StopReason.APPROVAL_MISMATCH, "already decided",
                             action_hash, actor=approver_id)
        return Approval(action_hash=action_hash, approver_id=approver_id, issued_at=now,
                        expires_at=expires, consumed=False)

    def consume(self, action_hash: str) -> Approval:
        now = self._clock.now()
        # Single conditional UPDATE: atomic under concurrent consumers.
        cur = self._conn.execute(
            "UPDATE approvals SET consumed=1 WHERE action_hash=? AND consumed=0 "
            "AND decision='APPROVED' AND julianday(expires_at) > julianday(?)",
            (action_hash, _iso_z(now)))
        row = self._row(action_hash)
        if cur.rowcount == 1:
            return Approval(action_hash=action_hash, approver_id=row[5],
                            issued_at=datetime.fromisoformat(row[6]),
                            expires_at=datetime.fromisoformat(row[3]), consumed=True)
        if row is None:
            raise self._deny("", StopReason.APPROVAL_MISMATCH, "unknown action hash",
                             action_hash, actor="executor")
        if row[4] is None:
            reason, detail = StopReason.APPROVAL_MISMATCH, "not decided"
        elif row[4] == "REJECTED":
            reason, detail = StopReason.APPROVAL_REJECTED, "rejected"
        elif row[4] == "CANCELLED":
            reason, detail = StopReason.APPROVAL_MISMATCH, "cancelled"
        elif row[7]:
            reason, detail = StopReason.APPROVAL_MISMATCH, "replay"
        else:
            reason, detail = StopReason.APPROVAL_EXPIRED, "expired"
        raise self._deny(row[1], reason, detail, action_hash, actor="executor")
