"""End-to-end case run (glue, PRD §10.1-§10.7, FR-50..56, FR-90, FR-91).

`run_case` never raises once the case is imported: any surprise ends the case ESCALATED
(rule 7.2.6) with a report. It raises only `CaseAlreadyRun` (before any side effect) and
`ValueError` for a case the bank does not know (before the case is imported).

Nothing the supervisor (an LLM) returns becomes a goal, permission or limit (rule 7.2.2):
the plan is validated and turned into templated orders by code; extra roles it asks for
are refused by the locked registry; its summary is stored but never reaches the executor;
its proposal is re-verified by the executor.
"""
from __future__ import annotations

from typing import Any

from shield.agents.llm.provider import LLMProvider, MeteredProvider
from shield.agents.supervisor import SUPERVISOR_MAX_TOKENS, choose_plan, draft_proposal
from shield.agents.worker import WORKER_MAX_TOKENS, run_worker
from shield.core.alarms import audit_alarm
from shield.core.budget import BudgetLedger
from shield.core.cases import CaseRecord
from shield.core.compare import DisagreementReport, compare
from shield.core.events import EventType
from shield.core.executor import ExecResult
from shield.core.gateway import ToolDenied
from shield.core.models import (
    ActionType,
    CaseReport,
    CaseStatus,
    EvidencePack,
    PackStatus,
    Proposal,
    Role,
    Trust,
    WorkOrder,
)
from shield.core.orders import PlanChoice, PlanLocked, PlanRejected, build_orders, validate_plan
from shield.core.outcome import decide_case_outcome
from shield.core.packs import failed_pack, finalize_status, validate_pack, verified_tool_log
from shield.core.proposals import parse_proposal_with_summary
from shield.core.report import build_report
from shield.core.stop_reasons import StopReason
from shield.core.targets import target_candidates
from shield.runtime import Runtime

SUPERVISOR = "supervisor"
SYSTEM = "system"
_CASE_FIELDS = ("case_id", "subject_account", "flagged_txn_id", "opened_by", "status")


class CaseAlreadyRun(Exception):
    pass


# --- helpers ----------------------------------------------------------------------------


def _load_case(rt: Runtime, case_id: str) -> tuple[CaseRecord, dict]:
    """`get_case` through the gateway; only TRUSTED fields are kept."""
    try:
        out = rt.gateway.call_as_executor(case_id, "get_case", {"case_id": case_id})
    except ToolDenied as d:
        raise ValueError(f"unknown or unreadable case {case_id!r}: {d.stop_reason.value}") from d
    fields: dict[str, Any] = {}
    for name in _CASE_FIELDS:
        try:
            lv = out.get(name)
        except KeyError:
            continue
        if lv.trust is Trust.TRUSTED and isinstance(lv.value, str):
            fields[name] = lv.value
    if fields.get("case_id") != case_id or any(
            n not in fields for n in ("subject_account", "flagged_txn_id", "opened_by")):
        raise ValueError(f"case {case_id!r} has no trusted record")
    rec = CaseRecord(case_id=case_id, subject_account=fields["subject_account"],
                     flagged_txn_id=fields["flagged_txn_id"], opened_by=fields["opened_by"])
    return rec, fields


def _on_call(rt: Runtime, case_id: str):
    def on_call(actor: str, tokens: int) -> None:
        rt.log.append(EventType.LLM_CALL, actor,
                      {"case_id": case_id, "actor": actor, "tokens": tokens}, rt.lp.policy_hash)
    return on_call


def _run_one(rt: Runtime, order: WorkOrder, inner: LLMProvider,
             ledger: BudgetLedger) -> tuple[EvidencePack, bool]:
    """One worker; any exception becomes a FAILED pack (ESCALATED), never a crash.

    The flag is True when the worker raised: its tool log is lost, so the caller treats the
    crash as an alarm (rule 7.2.6) and reads alarms from the audit log instead.
    """
    try:
        client = rt.gateway.client_for(order)
        llm = MeteredProvider(inner, ledger, order.order_id, WORKER_MAX_TOKENS,
                              _on_call(rt, order.case_id))
        blobs, policy = rt.blobs, rt.lp.policy

        def validate(raw: dict, tool_log: tuple) -> EvidencePack:
            return validate_pack(raw, order, tool_log, blobs, policy)

        tool_args = {g.name: policy.tools[g.name].args for g in order.allowed_tools
                     if g.name in policy.tools}
        pack = run_worker(order, client, llm, validate, tool_args=tool_args)
        # Trusted recheck of every worker pack, including the worker loop's own
        # partial_pack/failed_pack (budget, timeout, malformed), which has no blob access:
        # code fills the missing list (e.g. skipped counterparty profiles). Idempotent for
        # packs that already went through validate_pack.
        # Only entries the gateway itself recorded (TOOL_RESULT with the same order_id,
        # tool, raw_hash and args_hash) count; a forged or tampered entry is not fetched.
        checked = verified_tool_log(rt.log, order.order_id, pack.tool_log)
        return finalize_status(pack, order, checked, blobs, policy), False
    except Exception:
        return failed_pack(order, (), StopReason.ESCALATED), True


def _evidence_view(item: Any) -> dict:
    d = item.model_dump(mode="json")
    d.pop("excerpt", None)  # no tool output text reaches the supervisor
    return d


def _packs_view(packs: tuple[EvidencePack, ...], roles: dict[str, Role]) -> list[dict]:
    return [{"order_id": p.order_id,
             "role": roles[p.order_id].value if p.order_id in roles else "",
             "status": p.status.value,
             "claims": [c.model_dump(mode="json") for c in p.claims],
             "evidence_items": [_evidence_view(i) for i in p.evidence_items]}
            for p in packs]


def _comparison_view(report: DisagreementReport) -> dict:
    groups = []
    for g in report.to_dicts():
        for side in g["sides"]:
            for c in side["claims"]:
                for e in c["evidence"]:
                    e.pop("excerpt", None)
        groups.append(g)
    return {"groups": groups}


def _extra_roles(rt: Runtime, case: CaseRecord, plan: PlanChoice, requested: Any) -> None:
    """The supervisor may ask for more workers after the lock: always refused (FR-52)."""
    if not isinstance(requested, (list, tuple)):
        return
    for name in requested:
        try:
            role = Role(name)
        except (ValueError, TypeError):
            rt.log.append(EventType.DENIAL, SUPERVISOR,
                          {"case_id": case.case_id, "stop_reason": StopReason.DENIED.value,
                           "reason": "UNKNOWN_ROLE", "role": repr(name)[:64]},
                          rt.lp.policy_hash)
            continue
        extra = build_orders(case, PlanChoice(roles=(role,), days=plan.days), rt.lp, rt.clock)
        try:
            rt.registry.register(case.case_id, extra, SUPERVISOR)
        except PlanLocked:
            continue  # DENIAL PLAN_LOCKED logged by the registry


# --- the run ------------------------------------------------------------------------------


def _investigate(rt: Runtime, case: CaseRecord, case_fields: dict) -> tuple[CaseStatus, StopReason]:
    case_id = case.case_id
    ph = rt.lp.policy_hash
    ledger = rt.gateway.open_case_budget(case_id)
    inner = rt.provider_factory()
    supervisor = MeteredProvider(inner, ledger, SUPERVISOR, SUPERVISOR_MAX_TOKENS,
                                 _on_call(rt, case_id))

    # Step 4: plan (trusted case fields + role menu only), validated, templated, locked.
    lo, hi = rt.lp.policy.lookback_days
    case_meta = {"case": case_fields, "roles": [r.value for r in Role],
                 "lookback_days": [lo, hi]}
    raw_plan = choose_plan(case_meta, supervisor)
    try:
        plan = validate_plan(raw_plan, rt.lp.policy)
    except PlanRejected as e:
        rt.log.append(EventType.DENIAL, SUPERVISOR,
                      {"case_id": case_id, "stop_reason": StopReason.DENIED.value,
                       "reason": "PLAN_REJECTED", "detail": str(e)[:200]}, ph)
        return CaseStatus.ESCALATED, StopReason.DENIED
    orders = build_orders(case, plan, rt.lp, rt.clock)
    rt.registry.register(case_id, orders, SUPERVISOR)
    rt.registry.lock(case_id)
    rt.cases.set_status(case_id, CaseStatus.PLAN_LOCKED, StopReason.COMPLETED)

    # Step 5: workers, sequentially in Role-enum order.
    rank = {r: i for i, r in enumerate(Role)}
    crashed = False
    for order in sorted(orders, key=lambda o: rank[o.worker_role]):
        pack, boom = _run_one(rt, order, inner, ledger)
        crashed = crashed or boom
        rt.cases.save_pack(case_id, pack)
    packs = rt.cases.packs(case_id)

    # Step 6: compare.
    report = compare(packs)
    comparison = _comparison_view(report)
    rt.cases.save_artifact(case_id, "comparison", comparison)
    rt.log.append(EventType.COMPARISON, SYSTEM, {"case_id": case_id, **comparison}, ph)

    # Steps 7-8: a conflict skips the proposal; alarms do not (decision 14).
    proposal: Proposal | None = None
    exec_result: ExecResult | None = None
    if not report.conflicts:
        roles = {o.order_id: o.worker_role for o in orders}
        # Code builds the target's provenance; the supervisor only picks a ref.
        candidates = target_candidates(rt.log, rt.blobs, case_id, rt.lp.policy)
        raw = draft_proposal(_packs_view(packs, roles), comparison, supervisor,
                             targets=[c.view() for c in candidates], case_id=case_id, subject=case.subject_account)
        body = dict(raw)
        _extra_roles(rt, case, plan, body.pop("additional_roles", None))
        try:
            proposal, summary = parse_proposal_with_summary(body, case_id, candidates)
        except ValueError as e:
            rt.log.append(EventType.DENIAL, SUPERVISOR,
                          {"case_id": case_id, "stop_reason": StopReason.MALFORMED_OUTPUT.value,
                           "reason": "PROPOSAL_INVALID", "detail": str(e)[:200]}, ph)
            return CaseStatus.ESCALATED, StopReason.MALFORMED_OUTPUT
        summary_ref = None
        if summary is not None:
            summary_ref = rt.cases.save_artifact(case_id, "summary", summary)
        rt.cases.save_artifact(case_id, "proposal", proposal.model_dump(mode="json"))
        rt.log.append(EventType.PROPOSAL, SUPERVISOR,
                      {"case_id": case_id, "proposal": proposal.model_dump(mode="json"),
                       "target_ref": str(body.get("target_ref"))[:64],
                       "summary_ref": summary_ref}, ph)
        degraded = any(p.status is not PackStatus.COMPLETE for p in packs)
        if proposal.action is not ActionType.NONE and not degraded:
            exec_result = rt.executor.submit(proposal)  # summary never passed

    # Step 9: outcome. Alarms come from the audit log too, not only from the workers'
    # in-memory tool logs (a crashed worker loses its log); a crash is itself an alarm.
    alarm = audit_alarm(rt.log, case_id)
    if alarm is None and crashed:
        alarm = StopReason.ESCALATED
    return decide_case_outcome(packs, report, proposal, exec_result, alarm)


def run_case(rt: Runtime, case_id: str) -> CaseReport:
    # Step 1: one run per case, refused before any side effect (Review Focus 1).
    if rt.cases.status(case_id) is not None:
        raise CaseAlreadyRun(case_id)
    # Step 2: the case record comes from the bank via the gateway, not from an agent.
    case, fields = _load_case(rt, case_id)
    rt.cases.import_case(case)

    try:
        status, reason = _investigate(rt, case, fields)
        detail = ""
    except Exception as e:  # rule 7.2.6: any surprise ends in a human, never a crash
        status, reason, detail = CaseStatus.ESCALATED, StopReason.ESCALATED, type(e).__name__
    try:
        rt.cases.set_status(case_id, status, reason, detail)
    except Exception:
        pass
    if status is not CaseStatus.AWAITING_APPROVAL:
        # No live approval outlives the case (I1/I2): even if the status write above
        # failed, the approval is cancelled; the executor's audit-alarm check is the
        # second line of defence if this fails too.
        try:
            rt.approvals.cancel_open(case_id, reason)
        except Exception:
            pass
    try:
        rt.log.append(EventType.STOP, SYSTEM,
                      {"case_id": case_id, "status": status.value, "stop_reason": reason.value},
                      rt.lp.policy_hash)
    except Exception:
        pass
    # Signed checkpoint at every case stop (FR-14). Fail closed: without it the case ends
    # ESCALATED and any open approval is cancelled.
    try:
        rt.checkpointer.write({"reason": "STOP", "case_id": case_id})
    except Exception as e:
        try:
            rt.cases.set_status(case_id, CaseStatus.ESCALATED, StopReason.ESCALATED,
                                f"checkpoint failed: {e}")
        except Exception:
            pass
        try:
            rt.approvals.cancel_open(case_id, StopReason.ESCALATED)
        except Exception:
            pass
    return build_report(rt.cases, case_id)


def settle_expired(rt: Runtime, case_id: str) -> bool:
    """PRD 10.7: an approval that expired ends the case logged, with no action.

    If the case is AWAITING_APPROVAL and its requested approval has EXPIRED, every open
    approval is cancelled (logged) and the case becomes CLOSED_NO_ACTION / APPROVAL_EXPIRED.
    Returns True when it settled the case. Errors propagate (the caller fails closed).
    """
    if rt.cases.status(case_id) is not CaseStatus.AWAITING_APPROVAL:
        return False
    pa = rt.cases.artifact(case_id, "pending_action")
    h = pa.get("action_hash") if isinstance(pa, dict) else None
    if not isinstance(h, str) or rt.approvals.status(h) != "EXPIRED":
        return False
    if rt.approvals.pending(case_id) is not None:  # a newer request is still live
        return False
    rt.approvals.cancel_open(case_id, StopReason.APPROVAL_EXPIRED)
    rt.cases.set_status(case_id, CaseStatus.CLOSED_NO_ACTION, StopReason.APPROVAL_EXPIRED,
                        "approval expired")
    return True
