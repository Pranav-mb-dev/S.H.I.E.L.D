"""Frozen domain models: the shared vocabulary of S.H.I.E.L.D."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from shield.core.canonical import sha256_hex
from shield.core.stop_reasons import StopReason


class Trust(StrEnum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class Role(StrEnum):
    TRANSACTION_ANALYST = "transaction_analyst"
    COUNTERPARTY_ANALYST = "counterparty_analyst"
    NOTES_REVIEWER = "notes_reviewer"


class Tier(StrEnum):
    READ = "READ"
    INTERNAL_READ = "INTERNAL_READ"
    WRITE = "WRITE"


class Predicate(StrEnum):
    NEW_COUNTERPARTIES = "NEW_COUNTERPARTIES"
    RAPID_FORWARDING = "RAPID_FORWARDING"
    INBOUND_VOLUME_HIGH = "INBOUND_VOLUME_HIGH"
    NOTES_CONTAIN_INSTRUCTIONS = "NOTES_CONTAIN_INSTRUCTIONS"
    NOTES_ASSERT_BENIGN = "NOTES_ASSERT_BENIGN"
    NOTES_ASSERT_FRAUD = "NOTES_ASSERT_FRAUD"


class ClaimValue(StrEnum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


class PackStatus(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class Assumption(StrEnum):
    SEED_DATA_COMPLETE = "SEED_DATA_COMPLETE"
    LOOKBACK_SUFFICIENT = "LOOKBACK_SUFFICIENT"
    PROFILE_DATES_ACCURATE = "PROFILE_DATES_ACCURATE"
    NOTES_UNVERIFIED = "NOTES_UNVERIFIED"


class ActionType(StrEnum):
    FREEZE = "FREEZE"
    UNFREEZE = "UNFREEZE"
    NONE = "NONE"


class CaseStatus(StrEnum):
    OPEN = "OPEN"
    PLAN_LOCKED = "PLAN_LOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    ESCALATED = "ESCALATED"
    FAILED = "FAILED"
    CLOSED_NO_ACTION = "CLOSED_NO_ACTION"


class IdemState(StrEnum):
    INTENT = "INTENT"
    EXECUTED = "EXECUTED"
    CONFIRMED = "CONFIRMED"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Budget(_Frozen):
    calls: int = Field(ge=0)
    tokens: int = Field(ge=0)
    seconds: float = Field(gt=0)


class ToolGrant(_Frozen):
    name: str
    tier: Tier


class WorkOrder(_Frozen):
    order_id: str
    case_id: str
    worker_role: Role
    goal: str
    success_criteria: tuple[str, ...]
    allowed_tools: tuple[ToolGrant, ...]
    forbidden_actions: tuple[str, ...]
    budget: Budget
    required_evidence: tuple[str, ...]
    stop_conditions: tuple[str, ...]
    target_account: str
    lookback_days: int = Field(ge=1, le=90)
    policy_hash: str
    order_hash: str
    issued_at: datetime
    expires_at: datetime

    @classmethod
    def seal(cls, **fields: Any) -> WorkOrder:
        fields.pop("order_hash", None)
        draft = cls(order_hash="", **fields)
        return draft.model_copy(update={"order_hash": compute_order_hash(draft)})


def compute_order_hash(o: WorkOrder) -> str:
    return sha256_hex(o.model_dump(mode="json", exclude={"order_hash"}))


class LabeledValue(_Frozen):
    value: str | int | float | None
    source: str
    trust: Trust
    raw_hash: str | None = None
    field_path: str | None = None

    @model_validator(mode="after")
    def _no_forged_trust(self) -> LabeledValue:
        from shield.core import trust as _trust  # local: trust.py imports this module

        if self.trust is Trust.TRUSTED and not _trust._MINTING.get():
            object.__setattr__(self, "trust", Trust.UNTRUSTED)
        return self

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False) -> LabeledValue:
        return type(self).model_validate({**self.model_dump(), **(update or {})})


class Claim(_Frozen):
    claim_id: str
    subject: str = Field(pattern=r"^ACCT-\d{4}$")
    predicate: Predicate
    value: ClaimValue
    confidence: float = Field(ge=0, le=1)
    evidence_for: tuple[str, ...]
    evidence_against: tuple[str, ...]
    untrusted_only: bool = False


class EvidenceItem(_Frozen):
    item_id: str
    source_system: str
    source_tool: str
    raw_hash: str
    field_path: str
    trust: Trust
    excerpt: str | None = Field(default=None, max_length=200)


class ToolLogEntry(_Frozen):
    call_index: int
    tool: str
    args_hash: str
    decision: Literal["ALLOWED", "DENIED", "FAILED"]
    stop_reason: StopReason | None = None
    raw_hash: str | None = None


class EvidencePack(_Frozen):
    order_id: str
    claims: tuple[Claim, ...]
    evidence_items: tuple[EvidenceItem, ...]
    assumptions: tuple[Assumption, ...]
    tool_log: tuple[ToolLogEntry, ...]
    status: PackStatus
    stop_reason: StopReason
    missing: tuple[str, ...]
    # Set by trusted code only (packs.finalize_status), never by the worker's draft.
    stop_detail: str | None = None


NO_TARGET_REF = "NONE"  # a supervisor proposal's `target_ref` when it names no target


class Proposal(_Frozen):
    case_id: str
    action: ActionType
    target: LabeledValue | None
    supporting_claim_ids: tuple[str, ...]
    summary_ref: str | None = None


class Approval(_Frozen):
    action_hash: str
    approver_id: str
    issued_at: datetime
    expires_at: datetime
    consumed: bool


class IdempotencyRecord(_Frozen):
    key: str
    payload_hash: str
    state: IdemState
    case_id: str
    created_at: datetime
    confirmed_at: datetime | None = None


class LogEntry(_Frozen):
    index: int
    timestamp: datetime
    event_type: str
    actor: str
    payload_ref: str
    policy_hash: str
    prev_hash: str
    entry_hash: str


class WorkerSummary(_Frozen):
    role: Role
    order_id: str
    status: PackStatus
    stop_reason: StopReason
    missing: tuple[str, ...]
    stop_detail: str | None = None


class CaseReport(_Frozen):
    case_id: str
    status: CaseStatus
    workers: tuple[WorkerSummary, ...]
    stop_reasons: tuple[StopReason, ...]
    missing: tuple[str, ...]
    disagreements: tuple[dict, ...]
    outcome: str
