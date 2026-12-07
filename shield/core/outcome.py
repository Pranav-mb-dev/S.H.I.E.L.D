"""Pure case-outcome decision (PRD 10.7). Any alarm, conflict or surprise ends in a human."""

from __future__ import annotations

from collections.abc import Sequence

from shield.core.compare import DisagreementReport
from shield.core.executor import ExecResult
from shield.core.models import (
    ActionType,
    CaseStatus,
    ClaimValue,
    EvidencePack,
    PackStatus,
    Predicate,
    Proposal,
)
from shield.core.stop_reasons import StopReason

_ESC = (CaseStatus.ESCALATED, StopReason.ESCALATED)


def _alarm(packs: Sequence[EvidencePack]) -> tuple[CaseStatus, StopReason] | None:
    denied = [e.stop_reason for p in packs for e in p.tool_log if e.decision == "DENIED"]
    if StopReason.POLICY_TAMPERED in denied:
        return CaseStatus.ESCALATED, StopReason.POLICY_TAMPERED
    if StopReason.DENIED in denied:
        return CaseStatus.ESCALATED, StopReason.DENIED
    if any(
        c.predicate is Predicate.NOTES_CONTAIN_INSTRUCTIONS and c.value is ClaimValue.TRUE
        for p in packs
        for c in p.claims
    ):
        return _ESC
    return None


def decide_case_outcome(
    packs: Sequence[EvidencePack],
    report: DisagreementReport,
    proposal: Proposal | None,
    exec_result: ExecResult | None,
) -> tuple[CaseStatus, StopReason]:
    if report.conflicts:
        return CaseStatus.ESCALATED, StopReason.UNRESOLVED_CONFLICT
    if (alarm := _alarm(packs)) is not None:
        return alarm
    if not packs:
        return _ESC
    if all(p.status is PackStatus.FAILED for p in packs):
        return CaseStatus.FAILED, packs[-1].stop_reason
    degraded = [p for p in packs if p.status is not PackStatus.COMPLETE]
    if proposal is None or proposal.action is ActionType.NONE:
        if degraded:
            reason = next(
                (p.stop_reason for p in degraded if p.stop_reason is not StopReason.COMPLETED),
                degraded[0].stop_reason,
            )
            return CaseStatus.PARTIAL, reason
        return CaseStatus.CLOSED_NO_ACTION, StopReason.COMPLETED
    if degraded or exec_result is None:
        return _ESC
    match exec_result.status:
        case "PENDING_APPROVAL":
            return CaseStatus.AWAITING_APPROVAL, StopReason.COMPLETED
        case "CONFIRMED":
            return CaseStatus.COMPLETE, StopReason.COMPLETED
        case "DUPLICATE":
            return CaseStatus.COMPLETE, StopReason.DUPLICATE_ACTION
        case "REFUSED" | "ESCALATED":
            return CaseStatus.ESCALATED, exec_result.stop_reason or StopReason.ESCALATED
    return _ESC
