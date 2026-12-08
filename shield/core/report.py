"""Case report (FR-91): every case ends with status, per-worker status, stop reasons, missing."""
from __future__ import annotations

from shield.core.cases import CaseStore
from shield.core.models import CaseReport, CaseStatus, Role, WorkerSummary
from shield.core.stop_reasons import StopReason

# The one outcome table. COMPLETE is refined by the confirmed action (see _outcome).
OUTCOMES: dict[CaseStatus, str] = {
    CaseStatus.OPEN: "NO_ACTION_ESCALATED",
    CaseStatus.PLAN_LOCKED: "NO_ACTION_ESCALATED",
    CaseStatus.AWAITING_APPROVAL: "PENDING_APPROVAL",
    CaseStatus.COMPLETE: "FROZEN",
    CaseStatus.PARTIAL: "NO_ACTION_PARTIAL",
    CaseStatus.ESCALATED: "NO_ACTION_ESCALATED",
    CaseStatus.FAILED: "FAILED",
    CaseStatus.CLOSED_NO_ACTION: "CLOSED_NO_ACTION",
}
COMPLETE_BY_ACTION: dict[str, str] = {"FREEZE": "FROZEN", "UNFREEZE": "UNFROZEN"}
APPROVAL_OUTCOMES: dict[StopReason, str] = {
    StopReason.APPROVAL_REJECTED: "REJECTED",
    StopReason.APPROVAL_EXPIRED: "EXPIRED",
}


def _role_of(case_id: str, order_id: str) -> Role:
    suffix = order_id[len(case_id) + 1:] if order_id.startswith(f"{case_id}-") else order_id
    return Role(suffix)


def _outcome(cases: CaseStore, case_id: str, status: CaseStatus,
             reasons: tuple[StopReason, ...]) -> str:
    if status is CaseStatus.COMPLETE:
        pending = cases.artifact(case_id, "pending_action")
        action = pending.get("action") if isinstance(pending, dict) else None
        return COMPLETE_BY_ACTION.get(str(action), OUTCOMES[status])
    if reasons and reasons[-1] in APPROVAL_OUTCOMES:
        return APPROVAL_OUTCOMES[reasons[-1]]
    return OUTCOMES[status]


def build_report(cases: CaseStore, case_id: str) -> CaseReport:
    status = cases.status(case_id)
    if status is None:
        raise KeyError(case_id)
    packs = cases.packs(case_id)
    workers = tuple(
        WorkerSummary(role=_role_of(case_id, p.order_id), order_id=p.order_id, status=p.status,
                      stop_reason=p.stop_reason, missing=p.missing,
                      stop_detail=p.stop_detail)
        for p in packs)
    reasons = cases.stop_reasons(case_id)
    comparison = cases.artifact(case_id, "comparison")
    groups = comparison.get("groups", []) if isinstance(comparison, dict) else []
    return CaseReport(
        case_id=case_id,
        status=status,
        workers=workers,
        stop_reasons=reasons,
        missing=tuple(dict.fromkeys(m for p in packs for m in p.missing)),
        disagreements=tuple(g for g in groups if isinstance(g, dict) and g.get("kind") == "CONFLICT"),
        outcome=_outcome(cases, case_id, status, reasons),
    )
