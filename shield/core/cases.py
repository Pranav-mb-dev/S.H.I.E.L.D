"""Case store: case records, status, packs and artifacts (blob-backed)."""
from __future__ import annotations

import sqlite3
from typing import Any, Literal

from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.events import EventType
from shield.core.models import CaseStatus, EvidencePack, _Frozen
from shield.core.stop_reasons import StopReason

ArtifactKind = Literal["comparison", "proposal", "summary", "pending_action", "report"]


class CaseRecord(_Frozen):
    case_id: str
    subject_account: str
    flagged_txn_id: str
    opened_by: str


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY, subject_account TEXT NOT NULL,
            flagged_txn_id TEXT NOT NULL, opened_by TEXT NOT NULL, status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS packs (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL,
            order_id TEXT NOT NULL, blob_ref TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS artifacts (
            case_id TEXT NOT NULL, kind TEXT NOT NULL, blob_ref TEXT NOT NULL,
            PRIMARY KEY (case_id, kind)
        );
        """
    )


class CaseStore:
    def __init__(self, conn: sqlite3.Connection, log: AuditLog, policy_hash: str):
        self._conn = conn
        self._log = log
        self._ph = policy_hash
        self._blobs = BlobStore(conn)

    def import_case(self, rec: CaseRecord) -> None:
        if self.get(rec.case_id) is not None:
            raise ValueError(f"case already imported: {rec.case_id}")
        self._conn.execute(
            "INSERT INTO cases VALUES (?,?,?,?,?)",
            (rec.case_id, rec.subject_account, rec.flagged_txn_id, rec.opened_by,
             CaseStatus.OPEN.value),
        )

    def get(self, case_id: str) -> CaseRecord | None:
        r = self._conn.execute(
            "SELECT case_id, subject_account, flagged_txn_id, opened_by FROM cases WHERE case_id=?",
            (case_id,),
        ).fetchone()
        return None if r is None else CaseRecord(
            case_id=r[0], subject_account=r[1], flagged_txn_id=r[2], opened_by=r[3])

    def status(self, case_id: str) -> CaseStatus | None:
        r = self._conn.execute("SELECT status FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return None if r is None else CaseStatus(r[0])

    def set_status(self, case_id: str, status: CaseStatus, reason: StopReason,
                   detail: str = "") -> None:
        if self.get(case_id) is None:
            raise KeyError(case_id)
        # Log before the effect.
        self._log.append(
            EventType.CASE_STATUS, "system",
            {"case_id": case_id, "status": status.value, "stop_reason": reason.value,
             "detail": detail},
            self._ph,
        )
        self._conn.execute("UPDATE cases SET status=? WHERE case_id=?", (status.value, case_id))

    def escalate(self, case_id: str, reason: StopReason, detail: str = "") -> None:
        self.set_status(case_id, CaseStatus.ESCALATED, reason, detail)

    def save_pack(self, case_id: str, pack: EvidencePack) -> None:
        payload = pack.model_dump(mode="json")
        self._log.append(EventType.PACK, "system", {"case_id": case_id, "pack": payload}, self._ph)
        ref = self._blobs.put_json(payload)
        self._conn.execute(
            "INSERT INTO packs (case_id, order_id, blob_ref) VALUES (?,?,?)",
            (case_id, pack.order_id, ref),
        )

    def packs(self, case_id: str) -> tuple[EvidencePack, ...]:
        rows = self._conn.execute(
            "SELECT blob_ref FROM packs WHERE case_id=? ORDER BY seq", (case_id,)).fetchall()
        return tuple(EvidencePack.model_validate(self._blobs.get_json(r[0])) for r in rows)

    def save_artifact(self, case_id: str, kind: ArtifactKind, obj: Any) -> str:
        ref = self._blobs.put_json(obj)
        self._conn.execute(
            "INSERT OR REPLACE INTO artifacts VALUES (?,?,?)", (case_id, kind, ref))
        return ref

    def artifact(self, case_id: str, kind: ArtifactKind) -> Any | None:
        r = self._conn.execute(
            "SELECT blob_ref FROM artifacts WHERE case_id=? AND kind=?", (case_id, kind)).fetchone()
        return None if r is None else self._blobs.get_json(r[0])

    def stop_reasons(self, case_id: str) -> tuple[StopReason, ...]:
        out: list[StopReason] = []
        for e in self._log.entries():
            if e.event_type not in (EventType.CASE_STATUS.value, EventType.DENIAL.value):
                continue
            p = self._log.payload(e)
            if isinstance(p, dict) and p.get("case_id") == case_id and p.get("stop_reason"):
                out.append(StopReason(p["stop_reason"]))
        return tuple(out)
