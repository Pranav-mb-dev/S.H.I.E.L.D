"""Executor: the only component that can trigger a write (FR-70).

`submit` runs PRD §10.6 steps 1-9 over a proposal from the (untrusted) supervisor and,
when every gate passes, requests human approval. It never writes: the write path
(`execute`, steps 10-12) is added in Task 14. Every gate fails closed.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from shield.core.approval import ApprovalStore
from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.canonical import sha256_hex
from shield.core.cases import CaseStore
from shield.core.clock import Clock
from shield.core.events import EventType
from shield.core.gateway import Gateway, ToolDenied
from shield.core.idempotency import IdempotencyStore, canonical_target, idem_key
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
FROZEN = "FROZEN"
_ACTION_POLICY = {ActionType.FREEZE: "freeze", ActionType.UNFREEZE: "unfreeze"}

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
                 idem: IdempotencyStore, approvals: ApprovalStore, clock: Clock) -> None:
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

    # --- the steps -------------------------------------------------------------------

    def _submit(self, p: Proposal) -> ExecResult:
        case_id = p.case_id
        # Step 1: case state (FR-90). The executor loads the case itself.
        case = self._cases.get(case_id)
        if case is None:
            raise _Refuse(StopReason.DENIED, "unknown case")
        if self._cases.status(case_id) is CaseStatus.ESCALATED:
            raise _Refuse(StopReason.ESCALATED, "case is escalated")
        if not self._registry.is_locked(case_id):
            raise _Refuse(StopReason.DENIED, "plan not locked")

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
        rec = self._idem.get(key)
        if rec is not None:
            if rec.payload_hash != payload_hash:
                raise _Refuse(StopReason.IDEMPOTENCY_CONFLICT, "payload differs for key")
            if rec.state is IdemState.CONFIRMED:
                self._log_denial(case_id, p.action, StopReason.DUPLICATE_ACTION,
                                 "already confirmed")
                return ExecResult(case_id=case_id, status="DUPLICATE",
                                  stop_reason=StopReason.DUPLICATE_ACTION,
                                  detail="already confirmed")
            return self._reconcile(self._pending_for_reconcile(
                case_id, p.action, t, evidence_hashes, payload_hash, key))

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
        if prior is not None:  # CONSUMED with no idempotency record: never re-request
            raise _Refuse(StopReason.APPROVAL_MISMATCH, "approval already used")
        pending = PendingAction(case_id=case_id, action=p.action, target=t,
                                evidence_hashes=evidence_hashes, payload_hash=payload_hash,
                                action_hash=action_hash, idem_key=key, state_at_request=state)
        self._cases.save_artifact(case_id, "pending_action", pending.model_dump(mode="json"))
        self._log.append(EventType.PROPOSAL, ACTOR, pending.model_dump(mode="json"),
                         self._lp.policy_hash)
        self._approvals.request(case_id, action_hash, ap.approval_ttl_seconds)
        self._cases.set_status(case_id, CaseStatus.AWAITING_APPROVAL, StopReason.COMPLETED)
        return ExecResult(case_id=case_id, status="PENDING_APPROVAL", action_hash=action_hash)

    def _reconcile(self, pending: PendingAction) -> ExecResult:
        """Read back and confirm an INTENT/EXECUTED action. Replaced by Task 14's
        implementation; until then an in-flight write is not resolved here and escalates."""
        return ExecResult(case_id=pending.case_id, status="ESCALATED",
                          stop_reason=StopReason.ESCALATED, detail="reconcile not implemented")

    # --- helpers ---------------------------------------------------------------------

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
                             state_at_request="UNKNOWN")

    def _log_denial(self, case_id: str, action: Any, reason: StopReason, detail: str) -> None:
        act = action.value if isinstance(action, ActionType) else str(action)
        self._log.append(EventType.DENIAL, ACTOR,
                         {"case_id": case_id, "stop_reason": reason.value, "detail": detail,
                          "action": act}, self._lp.policy_hash)

    def _refuse(self, case_id: str, action: Any, reason: StopReason, detail: str) -> ExecResult:
        # Refusals do not change the case status: the orchestrator decides (decision 8).
        self._log_denial(case_id, action, reason, detail)
        return ExecResult(case_id=case_id, status="REFUSED", stop_reason=reason, detail=detail)

    def _escalate(self, case_id: str, e: BaseException) -> ExecResult:
        try:
            self._cases.escalate(case_id, StopReason.ESCALATED, repr(e))
        except Exception:
            pass  # escalation must not raise either (NFR-13)
        return ExecResult(case_id=case_id, status="ESCALATED", stop_reason=StopReason.ESCALATED,
                          detail=repr(e))
