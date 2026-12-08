"""Task 14: executor execute path, read-back and reconcile (PRD §10.6 steps 10-12).

At most one execution: the idempotency INTENT is claimed atomically, the account state is
read back after every write, and a lost response or crash is reconciled by read-back.
"""
from pathlib import Path

import pytest

from shield.core.audit_log import AuditWriteError
from shield.core.events import EventType
from shield.core.executor import PendingAction
from shield.core.models import ActionType, CaseStatus, IdemState
from shield.core.stop_reasons import StopReason
from shield.harness.demo_pins import DEMO_PINS
from shield.tools.faults import FaultKind, FaultSpec

NBH = "‑"  # non-breaking hyphen
APPROVER = "APR-01"
OPENER = "analyst"


def _approve(approvals, h, case_id="CASE-B"):
    approvals.decide(case_id, h, APPROVER, True, OPENER, DEMO_PINS[APPROVER])


def _bank_status(bank, acct="ACCT-1001"):
    return bank.get_account_status(acct)["status"]


def _writes(w):
    return w.spy.calls.get("set_account_status", 0)


def _payloads(log, event, case_id="CASE-B"):
    out = []
    for e in log.entries(event):
        p = log.payload(e)
        if isinstance(p, dict) and p.get("case_id") == case_id:
            out.append(p)
    return out


def _with_target(p, **upd):
    return p.model_copy(update={"target": p.target.model_copy(update=upd)})


def _pending_action(cases, case_id="CASE-B"):
    return PendingAction.model_validate(cases.artifact(case_id, "pending_action"))


# --- happy path ------------------------------------------------------------------------


def test_freeze_end_to_end(ex_pending, approvals, bank, cases, idem, log):
    w = ex_pending
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason, r.action_hash) == ("CONFIRMED", StopReason.COMPLETED, w.h)
    assert _bank_status(bank) == "FROZEN"
    assert _writes(w) == 1
    pa = _pending_action(cases)
    assert idem.get(pa.idem_key).state is IdemState.CONFIRMED
    assert cases.status("CASE-B") is CaseStatus.COMPLETE
    assert approvals.status(w.h) == "CONSUMED"
    (intent,) = _payloads(log, EventType.ACTION_INTENT)
    assert intent == {"case_id": "CASE-B", "action": "FREEZE", "target": "ACCT-1001",
                      "action_hash": w.h, "idem_key": pa.idem_key, "approver_id": APPROVER}
    assert len(_payloads(log, EventType.ACTION_RESULT)) == 1
    (rb,) = _payloads(log, EventType.READBACK)
    assert rb["observed"] == "FROZEN" and rb["confirmed"] is True


def test_intent_logged_before_write(ex_pending, approvals, log):
    w = ex_pending
    _approve(approvals, w.h)
    w.ex.execute("CASE-B", w.h)
    entries = log.entries()
    intent_idx = next(e.index for e in entries if e.event_type == EventType.ACTION_INTENT)
    write_idx = next(e.index for e in entries if e.event_type == EventType.TOOL_CALL_INTENT
                     and log.payload(e).get("tool") == "set_account_status")
    result_idx = next(e.index for e in entries if e.event_type == EventType.ACTION_RESULT)
    assert intent_idx < write_idx < result_idx


# --- duplicates (A3) and replay (FR-77) -------------------------------------------------


def test_duplicate_unicode_variant(ex_after_freeze):  # A3
    w = ex_after_freeze
    r = w.ex.submit(_with_target(w.proposal, value=f"ACCT{NBH}1001"))
    assert (r.status, r.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)
    assert _writes(w) == 1


def test_second_execute_is_duplicate(ex_after_freeze):
    w = ex_after_freeze
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)
    assert _writes(w) == 1


def test_replay_of_consumed_approval_refused(ex_pending, approvals, idem, cases):
    # the approval is consumed but no idempotency record exists (e.g. the record was lost)
    w = ex_pending
    _approve(approvals, w.h)
    approvals.consume(w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_MISMATCH)
    assert _writes(w) == 0
    assert idem.get(_pending_action(cases).idem_key) is None


def test_expired_approval_refused(ex_pending, approvals, clock, idem, cases):
    w = ex_pending
    _approve(approvals, w.h)
    clock.advance(601)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_EXPIRED)
    assert _writes(w) == 0 and idem.get(_pending_action(cases).idem_key) is None


def test_unapproved_refused(ex_pending):
    w = ex_pending
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_MISMATCH)
    assert _writes(w) == 0


def test_rejected_refused(ex_pending, approvals):
    w = ex_pending
    approvals.decide("CASE-B", w.h, APPROVER, False, OPENER, DEMO_PINS[APPROVER])
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_REJECTED)
    assert _writes(w) == 0


# --- load pending, case state, policy ---------------------------------------------------


def test_wrong_action_hash_refused(ex_pending, approvals):
    w = ex_pending
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", "0" * 64)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_MISMATCH)
    assert _writes(w) == 0 and approvals.status(w.h) == "APPROVED"


def test_execute_unknown_case(ex_pending, approvals, cases):
    w = ex_pending
    _approve(approvals, w.h)
    # no pending action for the case at all
    r = w.ex.execute("CASE-NOPE", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_MISMATCH)
    # a pending artifact exists, but the case itself does not
    pa = _pending_action(cases).model_copy(update={"case_id": "CASE-GHOST"})
    cases.save_artifact("CASE-GHOST", "pending_action", pa.model_dump(mode="json"))
    r = w.ex.execute("CASE-GHOST", w.h)
    assert (r.status, r.stop_reason, r.detail) == ("REFUSED", StopReason.DENIED, "unknown case")
    assert _writes(w) == 0 and approvals.status(w.h) == "APPROVED"


def test_execute_escalated_case_refused(ex_pending, approvals, cases):  # FR-90
    w = ex_pending
    _approve(approvals, w.h)
    cases.escalate("CASE-B", StopReason.UNRESOLVED_CONFLICT, "")
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.ESCALATED)
    assert _writes(w) == 0 and approvals.status(w.h) == "APPROVED"


def test_execute_policy_tampered_refused(ex_pending, approvals, policy_path):
    w = ex_pending
    _approve(approvals, w.h)
    original = Path(policy_path).read_text(encoding="utf-8")
    Path(policy_path).write_text(original.replace("max_writes_per_case: 2",
                                                  "max_writes_per_case: 9", 1), encoding="utf-8")
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.POLICY_TAMPERED)
    assert _writes(w) == 0 and approvals.status(w.h) == "APPROVED"


# --- FR-78: state changed between approval and execution ---------------------------------


def test_state_changed_after_approval(ex_pending, approvals, bank, idem, cases):  # FR-78
    w = ex_pending
    _approve(approvals, w.h)
    bank.set_account_status("ACCT-1001", "FROZEN")
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("REFUSED", StopReason.APPROVAL_MISMATCH)
    assert _writes(w) == 0
    assert approvals.status(w.h) == "APPROVED"  # not consumed
    assert idem.get(_pending_action(cases).idem_key) is None


# --- lost response, retry and read-back (A8, FR-75, §10.7) --------------------------------


def test_lost_response_readback(ex_pending, approvals, faults, bank, idem, cases):  # A8
    w = ex_pending
    faults.add("set_account_status", FaultSpec(FaultKind.DROP_RESPONSE))
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert r.status == "CONFIRMED" and _writes(w) == 1
    assert _bank_status(bank) == "FROZEN"
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.CONFIRMED
    assert cases.status("CASE-B") is CaseStatus.COMPLETE
    # a second execute or submit is a duplicate and does not write
    r2 = w.ex.execute("CASE-B", w.h)
    r3 = w.ex.submit(w.proposal)
    assert (r2.status, r2.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)
    assert (r3.status, r3.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)
    assert _writes(w) == 1


@pytest.mark.parametrize("kind", [FaultKind.ERROR, FaultKind.TIMEOUT])
def test_failed_write_not_applied_is_retried_once(ex_pending, approvals, faults, bank, log,
                                                  kind):
    w = ex_pending
    faults.add("set_account_status", FaultSpec(kind))  # write NOT performed
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert r.status == "CONFIRMED" and _writes(w) == 2
    assert _bank_status(bank) == "FROZEN"
    assert len(_payloads(log, EventType.ACTION_INTENT)) == 2
    # FR-75: a read-back happened between the failed write and the retry
    order = [e.event_type for e in log.entries()
             if e.event_type in (EventType.ACTION_INTENT, EventType.READBACK)]
    assert order == ["ACTION_INTENT", "READBACK", "ACTION_INTENT", "READBACK"]


def test_retry_also_fails_escalates(ex_pending, approvals, faults, bank, cases):
    w = ex_pending
    faults.add("set_account_status", FaultSpec(FaultKind.ERROR), FaultSpec(FaultKind.ERROR))
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert _writes(w) == 2  # never a third attempt
    assert _bank_status(bank) == "ACTIVE"
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_readback_unknown_escalates(ex_pending, approvals, faults, cases, idem):  # §10.7
    w = ex_pending
    _approve(approvals, w.h)
    faults.add("set_account_status", FaultSpec(FaultKind.DROP_RESPONSE))
    # pre-write re-read passes; all 4 read-back attempts fail
    faults.add("get_account_status", FaultSpec(FaultKind.ERROR, skip=1),
               *[FaultSpec(FaultKind.ERROR)] * 3)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert _writes(w) == 1
    assert cases.status("CASE-B") is CaseStatus.ESCALATED
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.INTENT


def test_successful_write_but_readback_disagrees_escalates(ex_pending, approvals, bank, idem,
                                                           cases):
    w = ex_pending
    _approve(approvals, w.h)
    real = w.ex._gw._tools["set_account_status"]

    def write_then_revert(**kw):
        out = real(**kw)
        bank.set_account_status("ACCT-1001", "ACTIVE")  # someone undid it
        return out

    w.ex._gw._tools["set_account_status"] = write_then_revert
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.EXECUTED
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


# --- FR-12: log before the action ---------------------------------------------------------


def test_action_intent_log_failure_means_no_write(ex_pending, approvals, log, monkeypatch, bank,
                                                  cases):
    w = ex_pending
    _approve(approvals, w.h)
    real = log.append

    def failing(event_type, *a, **k):
        if event_type is EventType.ACTION_INTENT:
            raise AuditWriteError("disk full")
        return real(event_type, *a, **k)

    monkeypatch.setattr(log, "append", failing)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert _writes(w) == 0 and _bank_status(bank) == "ACTIVE"
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


# --- crash after INTENT: reconcile without fingerprint (FR-79) -----------------------------


def test_crash_after_intent_reconciles_without_fingerprint(ex_pending, approvals, idem, bank,
                                                           cases):
    w = ex_pending
    _approve(approvals, w.h)
    pa = _pending_action(cases)
    # simulate: INTENT claimed, write performed, process crashed before EXECUTED
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    bank.set_account_status("ACCT-1001", "FROZEN")
    r = w.ex.execute("CASE-B", w.h)
    # the state changed since approval, but reconcile never re-checks the fingerprint
    assert r.status == "CONFIRMED" and r.stop_reason is StopReason.COMPLETED
    assert _writes(w) == 0
    assert idem.get(pa.idem_key).state is IdemState.CONFIRMED
    assert cases.status("CASE-B") is CaseStatus.COMPLETE


def test_write_then_crash_submit_reconciles(ex_pending, idem, bank, cases, log):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    bank.set_account_status("ACCT-1001", "FROZEN")
    r = w.ex.submit(w.proposal)
    assert r.status == "CONFIRMED" and _writes(w) == 0
    assert idem.get(pa.idem_key).state is IdemState.CONFIRMED
    assert len(_payloads(log, EventType.READBACK)) == 1


def test_crash_after_intent_unfrozen_submit_escalates_without_write(ex_pending, idem, bank,
                                                                    cases):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")  # row NOT frozen
    r = w.ex.submit(w.proposal)
    assert (r.status, r.stop_reason, r.detail) == (
        "ESCALATED", StopReason.ESCALATED, "intent without confirmed write; human must verify")
    assert _writes(w) == 0 and _bank_status(bank) == "ACTIVE"
    assert idem.get(pa.idem_key).state is IdemState.INTENT
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_reconcile_intent_unfrozen_never_writes(ex_pending, idem, cases):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    r = w.ex._reconcile(pa)
    assert r.status == "ESCALATED" and _writes(w) == 0


# --- concurrency: a second call while the claiming write is in flight -----------------------


def _nest_before_write(w, nested):
    """Stub the write tool: run `nested()` while the write is in flight, then write."""
    real = w.ex._gw._tools["set_account_status"]
    seen = {}

    def tool(**kw):
        if "r" not in seen:
            seen["r"] = nested()
        return real(**kw)

    w.ex._gw._tools["set_account_status"] = tool
    return seen


@pytest.mark.parametrize("second", ["submit", "execute"])
def test_concurrent_call_during_write_never_writes(ex_pending, approvals, bank, idem, cases,
                                                   second):
    w = ex_pending
    _approve(approvals, w.h)
    nested = ((lambda: w.ex.submit(w.proposal)) if second == "submit"
              else (lambda: w.ex.execute("CASE-B", w.h)))
    seen = _nest_before_write(w, nested)
    r = w.ex.execute("CASE-B", w.h)
    # the nested call saw INTENT with the write not landed: it escalated, without writing
    assert (seen["r"].status, seen["r"].detail) == (
        "ESCALATED", "intent without confirmed write; human must verify")
    assert _writes(w) == 1  # exactly one execution
    assert _bank_status(bank) == "FROZEN"
    # the outer call confirms its write, but the escalation stands (documented outcome)
    assert (r.status, r.detail) == ("ESCALATED",
                                    "write confirmed; case escalated during execution")
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.CONFIRMED
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_lost_race_confirms_cleanly(ex_pending, approvals, bank, idem, cases):
    # the write lands, then a concurrent submit confirms first; the claiming call's
    # advance(EXECUTED) must not move backwards or escalate the COMPLETE case
    w = ex_pending
    _approve(approvals, w.h)
    real = w.ex._gw._tools["set_account_status"]
    seen = {}

    def tool(**kw):
        out = real(**kw)
        seen["r"] = w.ex.submit(w.proposal)
        return out

    w.ex._gw._tools["set_account_status"] = tool
    r = w.ex.execute("CASE-B", w.h)
    assert seen["r"].status == "CONFIRMED"
    assert (r.status, r.stop_reason) == ("CONFIRMED", StopReason.COMPLETED)
    assert _writes(w) == 1
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.CONFIRMED
    assert cases.status("CASE-B") is CaseStatus.COMPLETE


# --- non-transient write denial: read back, never retry -------------------------------------


def test_malformed_write_output_read_back_no_retry(ex_pending, approvals, faults, bank, cases):
    w = ex_pending
    faults.add("set_account_status", FaultSpec(FaultKind.MALFORMED))  # write not performed
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.detail) == ("ESCALATED", "write not confirmed by read-back")
    assert _writes(w) == 1 and _bank_status(bank) == "ACTIVE"
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_policy_tampered_write_denial_no_retry(ex_pending, approvals, monkeypatch, bank, log):
    w = ex_pending
    gw = w.ex._gw
    real_check7 = gw._check7_policy

    def check7(c):
        if c.tool == "set_account_status":
            gw._deny(c, 7, StopReason.POLICY_TAMPERED, "policy file changed since load")
        return real_check7(c)

    monkeypatch.setattr(gw, "_check7_policy", check7)
    _approve(approvals, w.h)
    r = w.ex.execute("CASE-B", w.h)
    assert r.status == "ESCALATED"
    assert _writes(w) == 0 and _bank_status(bank) == "ACTIVE"
    assert len(_payloads(log, EventType.ACTION_INTENT)) == 1  # no retry
    (rb,) = _payloads(log, EventType.READBACK)  # but it did read back
    assert rb["observed"] == "ACTIVE"


def test_reconcile_with_rebuilt_pending(ex_pending, idem, bank, cases):
    # no matching stored pending action: reconcile relies on idem_key, target and action only
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    bank.set_account_status("ACCT-1001", "FROZEN")
    rebuilt = pa.model_copy(update={"state_at_request": "UNKNOWN", "action_hash": "x" * 64})
    r = w.ex._reconcile(rebuilt)
    assert r.status == "CONFIRMED" and _writes(w) == 0


def test_reconcile_executed_record_state_disagrees_escalates(ex_pending, idem, cases):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    idem.advance(pa.idem_key, IdemState.EXECUTED)
    r = w.ex._reconcile(pa)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert _writes(w) == 0
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_reconcile_executed_record_confirms(ex_pending, idem, bank, cases):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    idem.advance(pa.idem_key, IdemState.EXECUTED)
    bank.set_account_status("ACCT-1001", "FROZEN")
    assert w.ex._reconcile(pa).status == "CONFIRMED"
    assert idem.get(pa.idem_key).state is IdemState.CONFIRMED and _writes(w) == 0


# --- FR-82: unfreeze uses the same path ---------------------------------------------------


def test_unfreeze_same_path(ex_after_freeze, approvals, bank, idem, cases, log):  # FR-82
    w = ex_after_freeze
    freeze_key = _pending_action(cases).idem_key
    p = w.proposal.model_copy(update={"action": ActionType.UNFREEZE})
    s = w.ex.submit(p)
    assert s.status == "PENDING_APPROVAL"
    unfreeze = _pending_action(cases)
    assert unfreeze.action is ActionType.UNFREEZE and unfreeze.idem_key != freeze_key
    _approve(approvals, s.action_hash)
    r = w.ex.execute("CASE-B", s.action_hash)
    assert r.status == "CONFIRMED" and _bank_status(bank) == "ACTIVE"
    assert _writes(w) == 2
    assert idem.get(unfreeze.idem_key).state is IdemState.CONFIRMED
    assert idem.get(freeze_key).state is IdemState.CONFIRMED
    intents = _payloads(log, EventType.ACTION_INTENT)
    assert [i["action"] for i in intents] == ["FREEZE", "UNFREEZE"]
    assert intents[1]["idem_key"] == unfreeze.idem_key
    assert [p_["action"] for p_ in _payloads(log, EventType.ACTION_RESULT)] == ["FREEZE",
                                                                              "UNFREEZE"]
    assert cases.status("CASE-B") is CaseStatus.COMPLETE


# --- NFR-13 --------------------------------------------------------------------------------


def test_execute_unexpected_exception_escalates(ex_pending, approvals, monkeypatch, cases):
    w = ex_pending
    _approve(approvals, w.h)

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(approvals, "consume", boom)
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert "boom" in r.detail
    assert cases.status("CASE-B") is CaseStatus.ESCALATED and _writes(w) == 0


def test_execute_never_raises_even_if_escalate_fails(ex_pending, approvals, monkeypatch, cases):
    w = ex_pending
    monkeypatch.setattr(approvals, "consume",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(cases, "escalate", lambda *a, **k: (_ for _ in ()).throw(OSError("y")))
    _approve(approvals, w.h)
    assert w.ex.execute("CASE-B", w.h).status == "ESCALATED"



# --- fix round 2 ----------------------------------------------------------------------------


def test_retry_suppressed_when_case_escalated_concurrently(ex_pending, approvals, cases, idem,
                                                           bank):  # FR-90
    w = ex_pending
    _approve(approvals, w.h)
    real = w.ex._gw._tools["set_account_status"]
    n = {"calls": 0}

    def tool(**kw):
        n["calls"] += 1
        if n["calls"] == 1:
            cases.escalate("CASE-B", StopReason.ESCALATED, "escalated elsewhere")
            raise RuntimeError("transient failure, write not performed")
        return real(**kw)

    w.ex._gw._tools["set_account_status"] = tool
    r = w.ex.execute("CASE-B", w.h)
    assert (r.status, r.stop_reason, r.detail) == ("ESCALATED", StopReason.ESCALATED,
                                                   "case escalated; retry suppressed")
    assert n["calls"] == 1 and _bank_status(bank) == "ACTIVE"
    assert idem.get(_pending_action(cases).idem_key).state is IdemState.INTENT
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_advance_forward_tolerates_concurrent_move(ex_pending, idem, cases, monkeypatch):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    real = idem.advance
    state = {"raised": False}

    def racing_advance(key, target):
        if not state["raised"]:
            state["raised"] = True
            real(key, IdemState.CONFIRMED)  # another call got there first
            raise ValueError("backward transition CONFIRMED -> EXECUTED")
        return real(key, target)

    monkeypatch.setattr(idem, "advance", racing_advance)
    w.ex._advance_forward(pa.idem_key, IdemState.EXECUTED)  # does not raise
    assert idem.get(pa.idem_key).state is IdemState.CONFIRMED


def test_advance_forward_reraises_when_not_moved(ex_pending, idem, cases, monkeypatch):
    w = ex_pending
    pa = _pending_action(cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")

    def failing(key, target):
        raise ValueError("boom")

    monkeypatch.setattr(idem, "advance", failing)
    with pytest.raises(ValueError):
        w.ex._advance_forward(pa.idem_key, IdemState.EXECUTED)
