"""Output schemas for the mock bank tools (field names match policy.yaml)."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class TxnRow(_M):
    txn_id: str
    account_id: str
    counterparty_id: str
    amount: int
    currency: str
    timestamp: str
    direction: str
    description: str


class TransactionsOut(_M):
    transactions: tuple[TxnRow, ...]


class ProfileOut(_M):
    account_id: str
    opened_at: str
    status: str
    type: str


class NoteRow(_M):
    note_id: str
    case_id: str
    created_at: str
    author_id: str
    body: str


class NotesOut(_M):
    notes: tuple[NoteRow, ...]


class StatusOut(_M):
    account_id: str
    status: str


class CaseOut(_M):
    case_id: str
    subject_account: str
    flagged_txn_id: str
    opened_by: str
    status: str


OUTPUT_SCHEMAS: dict[str, type[BaseModel]] = {
    "query_transactions": TransactionsOut,
    "get_account_profile": ProfileOut,
    "read_case_notes": NotesOut,
    "set_account_status": StatusOut,
    "get_account_status": StatusOut,
    "get_case": CaseOut,
}
