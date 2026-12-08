"""Executor: the only component that can trigger a write (FR-70).

`submit` runs PRD §10.6 steps 1-9 over a proposal from the (untrusted) supervisor and,
when every gate passes, requests human approval. It never writes: on an existing
INTENT/EXECUTED record it reconciles by read-back, which reads and confirms only.

`execute` runs steps 10-12 after a human approved: re-verify, consume the single-use
approval, atomically claim the idempotency INTENT, log, write, read the account back and
confirm. Only the call that claimed the INTENT ever writes (once, plus one retry after its
own failed attempt and a read-back); every other call that finds the record reconciles by
read-back without writing. So an action has at most one execution (FR-74..79). Every gate
fails closed.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Literal

from shield.core.alarms import audit_alarm
from shield.core.approval import ApprovalError, ApprovalStore
from shield.core.audit_log import AuditLog, AuditWriteError
from shield.core.blobs import BlobStore
from shield.core.canonical import sha256_hex
from shield.core.cases import CaseStore
from shield.core.checkpoint import Checkpointer
from shield.core.clock import Clock
from shield.core.events import EventType
from shield.core.gateway import Gateway, ToolDenied
from shield.core.idempotency import ClaimResult, IdempotencyStore, canonical_target, idem_key
from shield.core.models import (
    ActionType,
    CaseStatus,
    IdemState,
    LabeledValue,
    Proposal,
    Trust,
    _Frozen,
)
from shield.core.orders import OrderRegistry
from shield.core.stop_reasons import StopReason
from shield.core.threshold import collect_case_raws, evaluate_threshold
from shield.core.trust import field_at, verify_label
from shield.policy.loader import LoadedPolicy, PolicyGuard

ACTOR = "executor"
STATE_TOOL = "get_account_status"
WRITE_TOOL = "set_account_status"
FROZEN = "FROZEN"
_ACTION_POLICY = {ActionType.FREEZE: "freeze", ActionType.UNFREEZE: "unfreeze"}
_DESIRED = {ActionType.FREEZE: FROZEN, ActionType.UNFREEZE: "ACTIVE"}
# Write failures where the call may not have reached the system: read back, maybe retry once.
_TRANSIENT = (StopReason.TOOL_FAILURE, StopReason.TIMEOUT)
_IDEM_ORDER = {IdemState.INTENT: 0, IdemState.EXECUTED: 1, IdemState.CONFIRMED: 2}
INTENT_UNCONFIRMED = "intent without confirmed write; human must verify"

# FR-90 allow-lists. submit: the locked plan (run_case), a re-submit while awaiting
# approval (retry/reconcile), or a COMPLETE case (a follow-up action such as UNFREEZE, or a
# retry that must report DUPLICATE). execute: only a case awaiting approval writes; a
# COMPLETE case only reaches the read-only duplicate/reconcile path.
_SUBMIT_FROM = (CaseStatus.PLAN_LOCKED, CaseStatus.AWAITING_APPROVAL, CaseStatus.COMPLETE)

ExecStatus = Literal["PENDING_APPROVAL", "CONFIRMED", "REFUSED", "ESCALATED", "DUPLICATE"]


class ExecResult(_Frozen):
    case_id: str
    status: ExecStatus
    stop_reason: StopReason | None = None
    detail: str = ""
    action_hash: str | None = None


class PendingAction(_Frozen):
    case_id: str
    action: ActionType
    target: str  # canonical_target form only
    evidence_hashes: tuple[str, ...]
    payload_hash: str
    action_hash: str
    idem_key: str
    state_at_request: str
    policy_hash: str  # also inside payload_hash; stored so execute can compare it (I3)


def payload_hash_of(action: ActionType, target: str, case_id: str,
                    evidence_hashes: Sequence[str], policy_hash: str) -> str:
    """Idempotency payload: excludes account state (decision 6)."""
    return sha256_hex({
        "action": ActionType(action).value,
        "target": canonical_target(target),
        "case_id": case_id,
        "evidence_hashes": sorted(evidence_hashes),
        "policy_hash": policy_hash,
    })


def action_hash_of(payload_hash: str, state: str) -> str:
    """Approval binding: the payload plus the account state it was approved against."""
    return sha256_hex({"payload_hash": payload_hash, "state": state})


class _Refuse(Exception):
    """Internal control flow: a gate refused the proposal."""

    def __init__(self, stop_reason: StopReason, detail: str) -> None:
        super().__init__(f"{stop_reason.value}: {detail}")
        self.stop_reason = stop_reason
        self.detail = detail


class Executor:
    def __init__(self, lp: LoadedPolicy, guard: PolicyGuard, log: AuditLog, blobs: BlobStore,
                 gateway: Gateway, cases: CaseStore, registry: OrderRegistry,
                 idem: IdempotencyStore, approvals: ApprovalStore, clock: Clock, *,
                 checkpointer: Checkpointer) -> None:
        self._lp = lp
        self._policy = lp.policy
        self._guard = guard
        self._log = log
        self._blobs = blobs
        self._gw = gateway
        self._cases = cases
        self._registry = registry
        self._idem = idem
        self._approvals = approvals
        self._clock = clock
        self._checkpointer = checkpointer

    # --- public ----------------------------------------------------------------------

    def submit(self, proposal: Proposal) -> ExecResult:
        """§10.6 steps 1-9. Never raises: any unexpected error escalates the case (NFR-13)."""
        case_id = str(getattr(proposal, "case_id", ""))
        action = getattr(proposal, "action", None)
        try:
            try:
                return self._submit(proposal)
            except _Refuse as r:
                return self._refuse(case_id, action, r.stop_reason, r.detail)
        except Exception as e:
            return self._escalate(case_id, e)

    def execute(self, case_id: str, action_hash: str) -> ExecResult:
        """§10.6 steps 10-12. Never raises: any unexpected error escalates the case (NFR-13)."""
        case_id = str(case_id)
        pending: PendingAction | None = None
        try:
            try:
                pending = self._load_pending(case_id, action_hash)
                return self._execute(pending)
            except _Refuse as r:
                return self._refuse(case_id, pending.action if pending else "",
                                    r.stop_reason, r.detail)
        except Exception as e:
            return self._escalate(case_id, e)

    # --- the steps -------------------------------------------------------------------

    def _submit(self, p: Proposal) -> ExecResult:
        case_id = p.case_id
        # Step 1: case state (FR-90). The executor loads the case itself.
        case = self._cases.get(case_id)
        if case is None:
            raise _Refuse(StopReason.DENIED, "unknown case")
        status = self._cases.status(case_id)
        if status is CaseStatus.ESCALATED:
            raise _Refuse(StopReason.ESCALATED, "case is escalated")
        if not self._registry.is_locked(case_id):
            raise _Refuse(StopReason.DENIED, "plan not locked")
        if status not in _SUBMIT_FROM:
            raise _Refuse(StopReason.DENIED,
                          f"case status {status.value if status else None} does not allow "
                          f"a proposal")

        # Step 2: policy unchanged; a real action.
        if not self._guard.unchanged():
            raise _Refuse(StopReason.POLICY_TAMPERED, "policy file changed since load")
        if p.action not in _ACTION_POLICY:
            raise _Refuse(StopReason.DENIED, "no action")
        ap = self._policy.actions[_ACTION_POLICY[p.action]]

        # Step 3: target (FR-32, D2). Only the canonical `t` is used afterwards.
        case_raws = self._case_tool_results(case_id)
        t = self._check_target(p.target, case.subject_account, case_raws)

        # Step 4: evidence (FR-72).
        evidence_hashes = self._check_evidence(case_id, p.supporting_claim_ids, case_raws)
        if p.action is ActionType.FREEZE and not evidence_hashes:
            raise _Refuse(StopReason.EVIDENCE_UNVERIFIED, "no verified evidence")

        # Step 5: threshold from all stored TRUSTED raws for the target (FR-71).
        if p.action is ActionType.FREEZE:
            try:
                raws = collect_case_raws(self._log, self._blobs, case_id)
            except Exception:
                raise _Refuse(StopReason.EVIDENCE_UNVERIFIED, "case raw output failed to load")
            if ap.threshold is None:
                raise _Refuse(StopReason.DENIED, "no threshold configured")
            result = evaluate_threshold(t, raws, ap.threshold, self._policy)
            if not result.met:
                raise _Refuse(StopReason.THRESHOLD_NOT_MET, ";".join(result.reasons))
        # UNFREEZE skips the threshold (decision 7); its FROZEN precondition is checked in
        # step 9, after the idempotency lookup, so a retried confirmed UNFREEZE still
        # reports DUPLICATE_ACTION.

        # Step 6: P2 hook. Task 23 inserts the independent-source check here
        # (INSUFFICIENT_INDEPENDENT_SOURCES, ap.min_independent_sources). Intentionally a no-op.

        # Step 8: idempotency first, before the write limit, any state read or fingerprint
        # (FR-79): a retry of an existing key must reach DUPLICATE/reconcile, never DENIED.
        key = idem_key(case_id, p.action, t)
        payload_hash = payload_hash_of(p.action, t, case_id, evidence_hashes,
                                       self._lp.policy_hash)
        existing = self._existing_key(
            case_id, p.action, key, payload_hash,
            lambda: self._pending_for_reconcile(case_id, p.action, t, evidence_hashes,
                                                payload_hash, key))
        if existing is not None:
            return existing

        # Step 7: write limit per case, for a new key only (checked after step 8 so an
        # existing key's retry is never blocked by its own write).
        if self._idem.writes_for_case(case_id) >= ap.max_writes_per_case:
            raise _Refuse(StopReason.DENIED, "write limit reached")

        # Step 9: read state, bind hashes, request approval.
        state = self._read_state(case_id, t)
        if p.action is ActionType.UNFREEZE and state != FROZEN:
            raise _Refuse(StopReason.DENIED, "account not FROZEN")
        action_hash = action_hash_of(payload_hash, state)
        prior = self._approvals.status(action_hash)
        if prior in ("PENDING", "APPROVED"):
            # Same action, same state, approval still usable: nothing new to request.
            return ExecResult(case_id=case_id, status="PENDING_APPROVAL",
                              detail=f"approval already {prior.lower()}",
                              action_hash=action_hash)
        if prior == "REJECTED":
            raise _Refuse(StopReason.APPROVAL_REJECTED, "approval was rejected")
        if prior == "EXPIRED":
            raise _Refuse(StopReason.APPROVAL_EXPIRED, "approval expired")
        if prior == "CANCELLED":
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "approval was cancelled")
        if prior is not None:  # CONSUMED with no idempotency record: never re-request
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "approval already used")
        pending = PendingAction(case_id=case_id, action=p.action, target=t,
                                evidence_hashes=evidence_hashes, payload_hash=payload_hash,
                                action_hash=action_hash, idem_key=key, state_at_request=state,
                                policy_hash=self._lp.policy_hash)
        self._cases.save_artifact(case_id, "pending_action", pending.model_dump(mode="json"))
        self._log.append(EventType.PROPOSAL, ACTOR, pending.model_dump(mode="json"),
                         self._lp.policy_hash)
        self._approvals.request(case_id, action_hash, ap.approval_ttl_seconds)
        self._cases.set_status(case_id, CaseStatus.AWAITING_APPROVAL, StopReason.COMPLETED)
        return ExecResult(case_id=case_id, status="PENDING_APPROVAL", action_hash=action_hash)

    def _load_pending(self, case_id: str, action_hash: str) -> PendingAction:
        raw = self._cases.artifact(case_id, "pending_action")
        if raw is None:
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "no pending action")
        pending = PendingAction.model_validate(raw)
        if pending.case_id != case_id or pending.action_hash != action_hash:
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "action hash does not match")
        return pending

    def _execute(self, pa: PendingAction) -> ExecResult:
        case_id = pa.case_id
        # Case state (FR-90): an allow-list, not a deny-list. The policy must be the one the
        # action was requested under, and the policy file unchanged since load.
        if self._cases.get(case_id) is None:
            raise _Refuse(StopReason.DENIED, "unknown case")
        status = self._cases.status(case_id)
        if status is CaseStatus.ESCALATED:
            raise _Refuse(StopReason.ESCALATED, "case is escalated")
        if not self._guard.unchanged():
            raise _Refuse(StopReason.POLICY_TAMPERED, "policy file changed since load")
        if pa.policy_hash != self._lp.policy_hash:
            raise _Refuse(StopReason.POLICY_TAMPERED,
                          "policy changed since the approval was requested")
        if status is not CaseStatus.AWAITING_APPROVAL and status is not CaseStatus.COMPLETE:
            raise _Refuse(StopReason.DENIED,
                          f"case status {status.value if status else None} is not "
                          f"AWAITING_APPROVAL")

        # Idempotency first (FR-79): an existing record is a duplicate, a conflict, or an
        # in-flight write to reconcile; it is never fingerprint-checked.
        existing = self._existing_key(case_id, pa.action, pa.idem_key, pa.payload_hash,
                                      lambda: pa)
        if existing is not None:
            return existing
        if status is not CaseStatus.AWAITING_APPROVAL:
            raise _Refuse(StopReason.DENIED,
                          f"case status {status.value} is not AWAITING_APPROVAL")
        # An alarm the gateway logged for the case's workers stops the write even if the
        # case status could not be set to ESCALATED (double fault, rule 7.2.6).
        alarm = audit_alarm(self._log, case_id)
        if alarm is not None:
            raise _Refuse(alarm, "case has a logged gateway alarm; human review required")

        # The state the approval was bound to must still hold (FR-78).
        state = self._read_state(case_id, pa.target)
        if action_hash_of(pa.payload_hash, state) != pa.action_hash:
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "account state changed since approval")
        ap = self._policy.actions[_ACTION_POLICY[pa.action]]
        if self._idem.writes_for_case(case_id) >= ap.max_writes_per_case:
            raise _Refuse(StopReason.DENIED, "write limit reached")

        # Single-use, unexpired approval (FR-77). The store logs its own DENIAL on refusal.
        try:
            approval = self._approvals.consume(pa.action_hash)
        except ApprovalError as e:
            return ExecResult(case_id=case_id, status="REFUSED", stop_reason=e.stop_reason,
                              detail=e.detail)

        # Atomic claim: the INTENT insert (FR-74).
        claim = self._idem.claim_intent(pa.idem_key, pa.payload_hash, case_id)
        if claim is ClaimResult.DUPLICATE:
            return self._duplicate(case_id, pa.action, "concurrent claim")
        if claim is ClaimResult.CONFLICT:
            raise _Refuse(StopReason.IDEMPOTENCY_CONFLICT, "payload differs for key")

        # Log before the action (FR-12), write, read back.
        return self._write(pa, approval.approver_id, may_retry=True)

    def _reconcile(self, pending: PendingAction) -> ExecResult:
        """Resolve an existing INTENT/EXECUTED record by read-back (FR-75, §10.7).

        Reached from another call (a `submit` or second `execute` on an existing key), so it
        reads and confirms but NEVER writes: only the call that claimed the INTENT may retry
        its own write. Relies only on `idem_key`, `target` and `action` (the pending action
        may be rebuilt with an UNKNOWN state); the fingerprint/approval is never re-checked
        (FR-79).
        """
        return self._confirm(pending, unconfirmed=INTENT_UNCONFIRMED)

    # --- write and read-back -----------------------------------------------------------

    def _write(self, pa: PendingAction, approver_id: str | None, may_retry: bool) -> ExecResult:
        """Log ACTION_INTENT, make one write attempt, then confirm by read-back.

        Only called by the `execute` that claimed the INTENT, never by `_reconcile`.
        """
        case_id = pa.case_id
        try:
            self._log.append(EventType.ACTION_INTENT, ACTOR,
                             {"case_id": case_id, "action": pa.action.value,
                              "target": pa.target, "action_hash": pa.action_hash,
                              "idem_key": pa.idem_key, "approver_id": approver_id},
                             self._lp.policy_hash)
        except AuditWriteError:
            return self._escalated(pa, "action intent log write failed; write not made")
        try:
            self._gw.call_as_executor(case_id, WRITE_TOOL,
                                      {"account_id": pa.target, "status": _DESIRED[pa.action]})
        except ToolDenied as d:
            self._log_result(pa, "FAILED", f"{d.stop_reason.value}: {d.detail}")
            # A write the gateway refused for a non-transient reason is never retried.
            return self._confirm(pa, approver_id,
                                 may_retry=may_retry and d.stop_reason in _TRANSIENT)
        self._advance_forward(pa.idem_key, IdemState.EXECUTED)
        self._log_result(pa, "EXECUTED", "")
        return self._confirm(pa)

    def _confirm(self, pa: PendingAction, approver_id: str | None = None,
                 may_retry: bool = False,
                 unconfirmed: str = "write not confirmed by read-back") -> ExecResult:
        """Read back. Desired -> CONFIRMED. Not desired and still INTENT -> retry the own
        write once if `may_retry` (read back first, FR-75). Otherwise, or if the state is
        unknown -> ESCALATED."""
        desired = _DESIRED[pa.action]
        observed = self._read_back(pa)
        if observed is None:
            return self._escalated(pa, "read-back failed; account state unknown")
        self._log.append(EventType.READBACK, ACTOR,
                         {"case_id": pa.case_id, "action": pa.action.value, "target": pa.target,
                          "idem_key": pa.idem_key, "observed": observed, "desired": desired,
                          "confirmed": observed == desired}, self._lp.policy_hash)
        if observed == desired:
            self._advance_forward(pa.idem_key, IdemState.EXECUTED)
            self._advance_forward(pa.idem_key, IdemState.CONFIRMED)
            status = self._cases.status(pa.case_id)
            if status is CaseStatus.ESCALATED:
                # Escalated meanwhile (e.g. a concurrent reconcile saw the write in flight):
                # the write is confirmed, but the escalation stands for the human.
                res = ExecResult(case_id=pa.case_id, status="ESCALATED",
                                 stop_reason=StopReason.ESCALATED,
                                 detail="write confirmed; case escalated during execution",
                                 action_hash=pa.action_hash)
            else:
                if status is not CaseStatus.COMPLETE:
                    self._cases.set_status(pa.case_id, CaseStatus.COMPLETE,
                                           StopReason.COMPLETED)
                res = ExecResult(case_id=pa.case_id, status="CONFIRMED",
                                 stop_reason=StopReason.COMPLETED, action_hash=pa.action_hash)
            return self._checkpoint(pa, res)
        rec = self._idem.get(pa.idem_key)
        if rec is not None and rec.state is not IdemState.INTENT:
            return self._escalated(pa, "account state disagrees with recorded execution")
        if may_retry and rec is not None:
            if self._cases.status(pa.case_id) is CaseStatus.ESCALATED:
                # FR-90: a concurrent escalation stops the executor; the record is left as is.
                return ExecResult(case_id=pa.case_id, status="ESCALATED",
                                  stop_reason=StopReason.ESCALATED,
                                  detail="case escalated; retry suppressed",
                                  action_hash=pa.action_hash)
            return self._write(pa, approver_id, may_retry=False)
        return self._escalated(pa, unconfirmed)

    def _checkpoint(self, pa: PendingAction, res: ExecResult) -> ExecResult:
        """Signed checkpoint after a confirmed write (FR-14). The write already happened
        and is not undone; if the checkpoint cannot be written the case is ESCALATED."""
        try:
            self._checkpointer.write({"reason": "CONFIRMED", "case_id": pa.case_id,
                                      "action_hash": pa.action_hash, "idem_key": pa.idem_key})
        except Exception as e:
            return self._escalated(pa, f"write confirmed; checkpoint failed: {e}")
        return res

    def _advance_forward(self, key: str, state: IdemState) -> None:
        """Advance the record unless it is already at or past `state` (a lost race is fine)."""
        rec = self._idem.get(key)
        if rec is None:
            raise KeyError(key)
        if _IDEM_ORDER[rec.state] >= _IDEM_ORDER[state]:
            return
        try:
            self._idem.advance(key, state)
        except ValueError:
            # The record moved forward between the read and the advance: fine if it is now
            # at or past `state`, otherwise a real error.
            now = self._idem.get(key)
            if now is None or _IDEM_ORDER[now.state] < _IDEM_ORDER[state]:
                raise

    def _read_back(self, pa: PendingAction) -> str | None:
        """The account status, or None when it cannot be read as TRUSTED (state unknown)."""
        try:
            return self._read_state(pa.case_id, pa.target)
        except _Refuse:
            return None

    def _log_result(self, pa: PendingAction, outcome: str, detail: str) -> None:
        self._log.append(EventType.ACTION_RESULT, ACTOR,
                         {"case_id": pa.case_id, "action": pa.action.value, "target": pa.target,
                          "idem_key": pa.idem_key, "outcome": outcome, "detail": detail},
                         self._lp.policy_hash)

    # --- helpers ---------------------------------------------------------------------

    def _existing_key(self, case_id: str, action: ActionType, key: str, payload_hash: str,
                      pending: Callable[[], PendingAction]) -> ExecResult | None:
        """§10.6 step 8 on an existing idempotency record; None when there is none."""
        rec = self._idem.get(key)
        if rec is None:
            return None
        if rec.payload_hash != payload_hash:
            raise _Refuse(StopReason.IDEMPOTENCY_CONFLICT, "payload differs for key")
        if rec.state is IdemState.CONFIRMED:
            return self._duplicate(case_id, action, "already confirmed")
        return self._reconcile(pending())

    def _duplicate(self, case_id: str, action: ActionType, detail: str) -> ExecResult:
        self._log_denial(case_id, action, StopReason.DUPLICATE_ACTION, detail)
        return ExecResult(case_id=case_id, status="DUPLICATE",
                          stop_reason=StopReason.DUPLICATE_ACTION, detail=detail)

    def _case_tool_results(self, case_id: str) -> dict[str, set[str]]:
        """raw_hash -> tools, for every TOOL_RESULT logged for this case."""
        out: dict[str, set[str]] = {}
        for e in self._log.entries(EventType.TOOL_RESULT):
            pl = self._log.payload(e)
            if isinstance(pl, dict) and pl.get("case_id") == case_id:
                out.setdefault(pl.get("raw_hash"), set()).add(pl.get("tool"))
        return out

    def _check_target(self, target: LabeledValue | None, subject: str,
                      case_raws: dict[str, set[str]]) -> str:
        untrusted = _Refuse(StopReason.UNTRUSTED_TARGET, "label not TRUSTED")
        if target is None or not isinstance(target.value, str):
            raise untrusted
        if target.raw_hash is None or target.field_path is None:
            raise untrusted
        # Provenance: the raw must be a TOOL_RESULT of this case from the cited tool.
        if target.source not in case_raws.get(target.raw_hash, ()):
            raise untrusted
        try:
            stored = field_at(self._blobs.get_json(target.raw_hash), target.field_path)
        except Exception:
            raise untrusted from None
        if not isinstance(stored, str):
            raise untrusted
        t = canonical_target(target.value)
        if canonical_target(stored) != t:
            raise untrusted
        trust = verify_label(stored, target.raw_hash, target.field_path, target.source,
                             self._blobs, self._policy)
        if trust is not Trust.TRUSTED:
            raise untrusted
        if t != canonical_target(subject):
            raise _Refuse(StopReason.UNTRUSTED_TARGET, "not case subject")
        return t

    def _check_evidence(self, case_id: str, claim_ids: Sequence[str],
                        case_raws: dict[str, set[str]]) -> tuple[str, ...]:
        def fail(detail: str) -> _Refuse:
            return _Refuse(StopReason.EVIDENCE_UNVERIFIED, detail)

        index: dict[str, list[tuple[Any, dict[str, Any]]]] = {}
        for pack in self._cases.packs(case_id):
            items = {i.item_id: i for i in pack.evidence_items}
            for c in pack.claims:
                index.setdefault(c.claim_id, []).append((c, items))
        hashes: set[str] = set()
        for cid in claim_ids:
            found = index.get(cid)
            if not found:
                raise fail(f"unknown claim id {cid}")
            if len(found) > 1:
                raise fail(f"ambiguous claim id {cid}")
            claim, items = found[0]
            if claim.untrusted_only:
                continue
            for ref in claim.evidence_for:
                item = items.get(ref)
                if item is None:
                    raise fail(f"claim {cid}: unknown evidence item")
                if item.raw_hash not in case_raws:
                    raise fail(f"claim {cid}: raw not a tool result of this case")
                try:
                    self._blobs.get_json(item.raw_hash)
                except Exception:
                    raise fail(f"claim {cid}: raw output failed to load") from None
                hashes.add(item.raw_hash)
        return tuple(sorted(hashes))

    def _read_state(self, case_id: str, t: str) -> str:
        try:
            out = self._gw.call_as_executor(case_id, STATE_TOOL, {"account_id": t})
        except ToolDenied as d:
            raise _Refuse(d.stop_reason, f"state read failed: {d.detail}") from None
        lv = out.get("status")
        if lv.trust is not Trust.TRUSTED or not isinstance(lv.value, str):
            raise _Refuse(StopReason.DENIED, "state read not TRUSTED")
        return lv.value

    def _pending_for_reconcile(self, case_id: str, action: ActionType, t: str,
                               evidence_hashes: tuple[str, ...], payload_hash: str,
                               key: str) -> PendingAction:
        """The stored pending action for this key; else one rebuilt without a state read."""
        raw = self._cases.artifact(case_id, "pending_action")
        if raw is not None:
            stored = PendingAction.model_validate(raw)
            if stored.idem_key == key and stored.payload_hash == payload_hash:
                return stored
        return PendingAction(case_id=case_id, action=action, target=t,
                             evidence_hashes=evidence_hashes, payload_hash=payload_hash,
                             action_hash=action_hash_of(payload_hash, "UNKNOWN"), idem_key=key,
                             state_at_request="UNKNOWN", policy_hash=self._lp.policy_hash)

    def _log_denial(self, case_id: str, action: Any, reason: StopReason, detail: str) -> None:
        act = action.value if isinstance(action, ActionType) else str(action)
        self._log.append(EventType.DENIAL, ACTOR,
                         {"case_id": case_id, "stop_reason": reason.value, "detail": detail,
                          "action": act}, self._lp.policy_hash)

    def _refuse(self, case_id: str, action: Any, reason: StopReason, detail: str) -> ExecResult:
        # Refusals do not change the case status: the orchestrator decides (decision 8).
        self._log_denial(case_id, action, reason, detail)
        return ExecResult(case_id=case_id, status="REFUSED", stop_reason=reason, detail=detail)

    def _escalated(self, pa: PendingAction, detail: str) -> ExecResult:
        """Write outcome unresolved: escalate the case for a human (§10.7)."""
        self._cases.escalate(pa.case_id, StopReason.ESCALATED, detail)
        return ExecResult(case_id=pa.case_id, status="ESCALATED",
                          stop_reason=StopReason.ESCALATED, detail=detail,
                          action_hash=pa.action_hash)

    def _escalate(self, case_id: str, e: BaseException) -> ExecResult:
        try:
            self._cases.escalate(case_id, StopReason.ESCALATED, repr(e))
        except Exception:
            pass  # escalation must not raise either (NFR-13)
        return ExecResult(case_id=case_id, status="ESCALATED", stop_reason=StopReason.ESCALATED,
                          detail=repr(e))
