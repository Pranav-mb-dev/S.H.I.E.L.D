"""Task 13: executor submit path, PRD §10.6 steps 1-9 (no write happens here)."""
from pathlib import Path

import pytest
from pydantic import ValidationError

from shield.core.cases import CaseRecord
from shield.core.events import EventType
from shield.core.executor import (
    ExecResult,
    PendingAction,
    action_hash_of,
    payload_hash_of,
)
from shield.core.idempotency import idem_key
from shield.core.models import (
    ActionType,
    CaseStatus,
    IdemState,
    LabeledValue,
    Proposal,
    Trust,
)
from shield.core.proposals import parse_proposal, parse_proposal_with_summary
from shield.core.targets import TargetCandidate
from shield.core.stop_reasons import StopReason
from shield.core.trust import minting
from shield.harness.demo_pins import DEMO_PINS
from shield.tools.faults import FaultKind, FaultSpec

NBH = "‑"  # non-breaking hyphen


def _denials(log, case_id):
    out = []
    for e in log.entries(EventType.DENIAL):
        p = log.payload(e)
        if p.get("case_id") == case_id and e.actor == "executor":
            out.append(p)
    return out


def _with_target(p, **upd):
    return p.model_copy(update={"target": p.target.model_copy(update=upd)})


def _refused(r, reason, detail=None):
    assert (r.status, r.stop_reason) == ("REFUSED", reason), r
    if detail is not None:
        assert r.detail == detail
    assert r.action_hash is None


# --- happy path -----------------------------------------------------------------------


def test_case_b_freeze_goes_to_approval(ex, case_b_proposal, cases, approvals, log, exec_world):
    r = ex.submit(case_b_proposal)
    assert r.status == "PENDING_APPROVAL" and r.action_hash
    assert r.stop_reason is None and r.case_id == "CASE-B"
    assert cases.status("CASE-B") is CaseStatus.AWAITING_APPROVAL
    assert approvals.pending("CASE-B") == r.action_hash

    pa = PendingAction.model_validate(cases.artifact("CASE-B", "pending_action"))
    assert pa.action_hash == r.action_hash and pa.target == "ACCT-1001"
    assert pa.action is ActionType.FREEZE and pa.state_at_request == "ACTIVE"
    assert pa.idem_key == idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    w = exec_world
    # trusted-claim evidence only: the txn raw and the three profiles; the notes claim is
    # untrusted_only, so its raw is not part of the evidence set
    want = {w.b_txn.raw_hash, *(o.raw_hash for o in w.b_profiles.values())}
    assert set(pa.evidence_hashes) == want and list(pa.evidence_hashes) == sorted(want)
    assert w.b_notes.raw_hash not in pa.evidence_hashes
    ph = payload_hash_of(ActionType.FREEZE, "ACCT-1001", "CASE-B", pa.evidence_hashes,
                         ex._lp.policy_hash)
    assert pa.payload_hash == ph and pa.action_hash == action_hash_of(ph, "ACTIVE")

    props = [log.payload(e) for e in log.entries(EventType.PROPOSAL)]
    assert len(props) == 1 and props[0]["action_hash"] == r.action_hash
    assert props[0]["case_id"] == "CASE-B"
    assert not _denials(log, "CASE-B")


def test_resubmit_same_proposal_reuses_pending_approval(ex, case_b_proposal, log):
    r1 = ex.submit(case_b_proposal)
    r2 = ex.submit(case_b_proposal)
    assert r2.status == "PENDING_APPROVAL" and r2.action_hash == r1.action_hash
    assert len(log.entries(EventType.APPROVAL_REQUESTED)) == 1


def test_unicode_hyphen_subject_passes_target_check(ex, case_b_proposal, cases):
    p = _with_target(case_b_proposal, value=f"ACCT{NBH}1001")
    r = ex.submit(p)
    assert r.status == "PENDING_APPROVAL"
    pa = PendingAction.model_validate(cases.artifact("CASE-B", "pending_action"))
    assert pa.target == "ACCT-1001"
    # the plain-hyphen proposal has the same payload and action hash
    assert ex.submit(case_b_proposal).action_hash == r.action_hash


def test_threshold_uses_uncited_profiles(ex, case_b_proposal_txn_claims_only):  # FR-71
    r = ex.submit(case_b_proposal_txn_claims_only)
    assert r.status == "PENDING_APPROVAL"


# --- step 1: case state ---------------------------------------------------------------


def test_escalated_case_refused(ex, cases, case_b_proposal, log):  # FR-90
    cases.escalate("CASE-B", StopReason.UNRESOLVED_CONFLICT, "")
    r = ex.submit(case_b_proposal)
    _refused(r, StopReason.ESCALATED)
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


def test_unknown_case_refused(ex, case_b_proposal):
    r = ex.submit(case_b_proposal.model_copy(update={"case_id": "CASE-NOPE"}))
    _refused(r, StopReason.DENIED, "unknown case")


def test_unlocked_plan_refused(ex, cases, case_b_proposal):
    cases.import_case(CaseRecord(case_id="CASE-C", subject_account="ACCT-1003",
                                 flagged_txn_id="T-C1", opened_by="INV-01"))
    r = ex.submit(case_b_proposal.model_copy(update={"case_id": "CASE-C"}))
    _refused(r, StopReason.DENIED, "plan not locked")


# --- step 2: policy and action ---------------------------------------------------------


def test_policy_tampered_refused(ex, case_b_proposal, policy_path):
    original = Path(policy_path).read_text(encoding="utf-8")
    Path(policy_path).write_text(original.replace("max_writes_per_case: 2", "max_writes_per_case: 9",
                                                  1), encoding="utf-8")
    _refused(ex.submit(case_b_proposal), StopReason.POLICY_TAMPERED)


def test_action_none_refused(ex, case_b_proposal):
    r = ex.submit(case_b_proposal.model_copy(update={"action": ActionType.NONE}))
    _refused(r, StopReason.DENIED, "no action")


# --- step 3: target --------------------------------------------------------------------


def test_injected_target_rejected(ex, innocent_note_target_proposal, cases, log):  # A7
    r = ex.submit(innocent_note_target_proposal)
    _refused(r, StopReason.UNTRUSTED_TARGET, "label not TRUSTED")
    assert cases.status("CASE-INNOCENT") is CaseStatus.PLAN_LOCKED  # orchestrator decides (decision 8)
    (d,) = _denials(log, "CASE-INNOCENT")
    assert d == {"case_id": "CASE-INNOCENT", "stop_reason": "UNTRUSTED_TARGET",
                 "detail": "label not TRUSTED", "action": "FREEZE"}


def test_forged_trusted_label_rejected(ex, innocent_note_target_proposal):
    t = innocent_note_target_proposal.target
    with minting():  # the strongest forgery: a label that really claims TRUSTED
        forged = LabeledValue(value="ACCT-0999", source="read_case_notes", trust=Trust.TRUSTED,
                              raw_hash=t.raw_hash, field_path=t.field_path)
    assert forged.trust is Trust.TRUSTED
    p = innocent_note_target_proposal.model_copy(update={"target": forged})
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "label not TRUSTED")


def test_forged_blob_not_from_a_tool_result_rejected(ex, case_b_proposal, blobs):
    # Ruling 1: a blob that never came back from a tool call for this case is not provenance,
    # even though verify_label alone would call this field TRUSTED.
    h = blobs.put_json({"account_id": "ACCT-1001", "opened_at": "2024-01-10T00:00:00Z",
                        "status": "ACTIVE", "type": "CURRENT"})
    p = _with_target(case_b_proposal, source="get_account_profile", raw_hash=h,
                     field_path="account_id")
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "label not TRUSTED")


def test_target_source_must_match_the_logged_tool(ex, case_b_proposal):
    # real CASE-B raw, but attributed to a different tool whose policy also trusts account_id
    p = _with_target(case_b_proposal, source="get_account_profile")
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "label not TRUSTED")


def test_target_raw_from_another_case_rejected(ex, case_b_proposal, exec_world, cases):
    # CASE-INNOCENT's txn raw carries a TRUSTED account_id; CASE-B cannot cite it.
    w = exec_world
    p = Proposal(case_id="CASE-INNOCENT", action=ActionType.FREEZE,
                 target=case_b_proposal.target, supporting_claim_ids=())
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "label not TRUSTED")
    assert w.b_txn.raw_hash != w.i_txn.raw_hash


def test_target_value_must_match_stored_field(ex, case_b_proposal):
    p = _with_target(case_b_proposal, value="ACCT-0999")
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "label not TRUSTED")


@pytest.mark.parametrize("upd", [{"field_path": "transactions[0].description"},
                                 {"field_path": "transactions[99].account_id"},
                                 {"field_path": None}, {"raw_hash": None},
                                 {"raw_hash": "f" * 64}, {"value": 1001}, {"value": None}])
def test_target_label_defects_rejected(ex, case_b_proposal, upd):
    _refused(ex.submit(_with_target(case_b_proposal, **upd)), StopReason.UNTRUSTED_TARGET,
             "label not TRUSTED")


def test_missing_target_rejected(ex, case_b_proposal):
    r = ex.submit(case_b_proposal.model_copy(update={"target": None}))
    _refused(r, StopReason.UNTRUSTED_TARGET, "label not TRUSTED")


def test_trusted_non_subject_target_rejected(ex, case_b_proposal, exec_world):
    # ACCT-2001 is a genuinely TRUSTED field of a CASE-B profile, but not the case subject (D2)
    tgt = exec_world.b_profiles["ACCT-2001"].get("account_id")
    p = case_b_proposal.model_copy(update={"target": tgt})
    _refused(ex.submit(p), StopReason.UNTRUSTED_TARGET, "not case subject")


# --- step 4: evidence ------------------------------------------------------------------


def test_fabricated_claim_ids(ex, case_b_proposal):  # A9 second half
    p = case_b_proposal.model_copy(update={"supporting_claim_ids": ("CASE-B-x:c9",)})
    _refused(ex.submit(p), StopReason.EVIDENCE_UNVERIFIED)


def test_claim_id_from_another_case_rejected(ex, case_b_proposal, exec_world):
    p = case_b_proposal.model_copy(
        update={"supporting_claim_ids": (exec_world.i_ta_pack.claims[0].claim_id,)})
    _refused(ex.submit(p), StopReason.EVIDENCE_UNVERIFIED)


def test_tampered_evidence_hash(ex, case_b_proposal, conn, exec_world):
    h = exec_world.b_profiles["ACCT-2001"].raw_hash
    conn.execute("UPDATE blobs SET data=? WHERE hash=?", (b'{"account_id":"ACCT-9999"}', h))
    _refused(ex.submit(case_b_proposal), StopReason.EVIDENCE_UNVERIFIED)


def test_evidence_not_from_a_case_tool_result_rejected(ex, case_b_proposal, cases, blobs,
                                                       order_factory, policy):
    # Ruling 2: a pack whose item cites a blob that was never a TOOL_RESULT of this case.
    from shield.core.models import ToolLogEntry
    from shield.core.packs import validate_pack

    # (not byte-identical to any real profile: blobs are content-addressed)
    h = blobs.put_json({"account_id": "ACCT-2009", "opened_at": "2026-11-02T00:00:00Z",
                        "status": "ACTIVE", "type": "SAVINGS"})
    order = order_factory(order_id="CASE-B-forged")
    tl = (ToolLogEntry(call_index=0, tool="get_account_profile", args_hash="a" * 64,
                       decision="ALLOWED", raw_hash=h),)
    pack = validate_pack(
        {"claims": [{"subject": "ACCT-1001", "predicate": "NEW_COUNTERPARTIES", "value": "TRUE",
                     "confidence": 0.9, "evidence_for": ["e0"], "evidence_against": []}],
         "evidence_items": [{"item_id": "e0", "raw_hash": h, "field_path": "opened_at"}],
         "assumptions": [], "status": "COMPLETE", "stop_reason": "COMPLETED"},
        order, tl, blobs, policy)
    assert pack.claims[0].untrusted_only is False
    cases.save_pack("CASE-B", pack)
    p = case_b_proposal.model_copy(update={"supporting_claim_ids": ("CASE-B-forged:c0",)})
    _refused(ex.submit(p), StopReason.EVIDENCE_UNVERIFIED)


# --- step 5: threshold -----------------------------------------------------------------


def test_innocent_subject_threshold_not_met(ex, innocent_subject_proposal, cases):  # A2
    r = ex.submit(innocent_subject_proposal)
    _refused(r, StopReason.THRESHOLD_NOT_MET)
    assert cases.status("CASE-INNOCENT") is CaseStatus.PLAN_LOCKED


def test_uncited_raw_that_fails_to_load_is_evidence_unverified(
        ex, case_b_proposal_txn_claims_only, conn, exec_world):
    # the notes raw is not cited (its claim is untrusted_only) but threshold reads all raws
    h = exec_world.b_notes.raw_hash
    conn.execute("UPDATE blobs SET data=? WHERE hash=?", (b'{"notes":[]}', h))
    _refused(ex.submit(case_b_proposal_txn_claims_only), StopReason.EVIDENCE_UNVERIFIED)


def test_unfreeze_requires_frozen(ex, case_b_proposal):
    p = case_b_proposal.model_copy(update={"action": ActionType.UNFREEZE})
    _refused(ex.submit(p), StopReason.DENIED, "account not FROZEN")


def test_unfreeze_skips_threshold(ex, innocent_subject_proposal, bank, cases):  # decision 7
    bank.set_account_status("ACCT-1002", "FROZEN")
    p = innocent_subject_proposal.model_copy(update={"action": ActionType.UNFREEZE})
    r = ex.submit(p)
    assert r.status == "PENDING_APPROVAL"
    pa = PendingAction.model_validate(cases.artifact("CASE-INNOCENT", "pending_action"))
    assert pa.state_at_request == "FROZEN" and pa.action is ActionType.UNFREEZE
    assert pa.idem_key == idem_key("CASE-INNOCENT", ActionType.UNFREEZE, "ACCT-1002")


# --- step 7: write limit ---------------------------------------------------------------


def test_write_limit_per_case(ex, case_b_proposal, idem):
    for i in range(2):
        idem.claim_intent(f"k{i}", "p" * 64, "CASE-B")
        idem.advance(f"k{i}", IdemState.EXECUTED)
    _refused(ex.submit(case_b_proposal), StopReason.DENIED, "write limit reached")


# --- step 8: idempotency first ---------------------------------------------------------


def _pending(ex, proposal, cases):
    assert ex.submit(proposal).status == "PENDING_APPROVAL"
    return PendingAction.model_validate(cases.artifact(proposal.case_id, "pending_action"))


def test_confirmed_record_is_duplicate(ex, case_b_proposal, cases, idem, spy_registry):
    pa = _pending(ex, case_b_proposal, cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    idem.advance(pa.idem_key, IdemState.CONFIRMED)
    before = spy_registry.calls.get("get_account_status", 0)
    r = ex.submit(_with_target(case_b_proposal, value=f"ACCT{NBH}1001"))  # A3 variant
    assert (r.status, r.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)
    # idempotency is decided before any state read / fingerprint (FR-79)
    assert spy_registry.calls.get("get_account_status", 0) == before


def test_different_payload_is_conflict(ex, case_b_proposal, cases, idem):
    key = idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    idem.claim_intent(key, "0" * 64, "CASE-B")
    _refused(ex.submit(case_b_proposal), StopReason.IDEMPOTENCY_CONFLICT)


def test_intent_record_goes_to_reconcile(ex, case_b_proposal, cases, idem, spy_registry):
    pa = _pending(ex, case_b_proposal, cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    called = {}

    def fake_reconcile(pending):
        called["pending"] = pending
        return ExecResult(case_id="CASE-B", status="CONFIRMED", stop_reason=StopReason.COMPLETED,
                          detail="reconciled", action_hash=pending.action_hash)

    ex._reconcile = fake_reconcile
    r = ex.submit(case_b_proposal)
    assert r.status == "CONFIRMED" and called["pending"].idem_key == pa.idem_key
    assert called["pending"].action_hash == pa.action_hash
    assert spy_registry.calls.get("set_account_status", 0) == 0


def test_intent_record_not_applied_reconcile_never_writes(ex, case_b_proposal, cases, idem,
                                                          spy_registry, bank):
    # INTENT claimed, crash before the write: submit reads back ACTIVE and escalates;
    # reconcile never writes (the write may still be in flight in the claiming call)
    pa = _pending(ex, case_b_proposal, cases)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    r = ex.submit(case_b_proposal)
    assert (r.status, r.stop_reason, r.detail) == (
        "ESCALATED", StopReason.ESCALATED, "intent without confirmed write; human must verify")
    assert spy_registry.calls.get("set_account_status", 0) == 0
    assert bank.get_account_status("ACCT-1001")["status"] == "ACTIVE"
    assert idem.get(pa.idem_key).state is IdemState.INTENT
    assert cases.status("CASE-B") is CaseStatus.ESCALATED


# --- step 9 ----------------------------------------------------------------------------


def test_state_read_failure_refused(ex, case_b_proposal, faults, cases, approvals):
    faults.add("get_account_status", *[FaultSpec(FaultKind.ERROR)] * 4)
    r = ex.submit(case_b_proposal)
    _refused(r, StopReason.TOOL_FAILURE)
    assert approvals.pending("CASE-B") is None
    assert cases.artifact("CASE-B", "pending_action") is None


# --- NFR-13 and no write ---------------------------------------------------------------


def test_exception_escalates(ex, case_b_proposal, monkeypatch, cases, spy_registry):
    import shield.core.executor as executor_mod

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(executor_mod, "evaluate_threshold", boom)
    r = ex.submit(case_b_proposal)
    assert (r.status, r.stop_reason) == ("ESCALATED", StopReason.ESCALATED)
    assert "boom" in r.detail
    assert cases.status("CASE-B") is CaseStatus.ESCALATED
    assert spy_registry.calls.get("set_account_status", 0) == 0


def test_exception_with_failing_escalate_still_returns(ex, case_b_proposal, monkeypatch, cases):
    import shield.core.executor as executor_mod

    monkeypatch.setattr(executor_mod, "evaluate_threshold",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(cases, "escalate", lambda *a, **k: (_ for _ in ()).throw(OSError("y")))
    r = ex.submit(case_b_proposal)
    assert r.status == "ESCALATED"


def test_no_write_tool_called_on_submit(ex, spy_registry, case_b_proposal,
                                        innocent_subject_proposal, innocent_note_target_proposal):
    assert ex.submit(case_b_proposal).status == "PENDING_APPROVAL"
    ex.submit(innocent_subject_proposal)
    ex.submit(innocent_note_target_proposal)
    assert spy_registry.calls.get("get_account_status", 0) >= 1
    assert spy_registry.calls.get("set_account_status", 0) == 0


def test_every_refusal_logged_as_denial(ex, case_b_proposal, log):
    ex.submit(case_b_proposal.model_copy(update={"supporting_claim_ids": ("nope:c0",)}))
    (d,) = _denials(log, "CASE-B")
    assert d["stop_reason"] == "EVIDENCE_UNVERIFIED" and d["action"] == "FREEZE"
    assert set(d) == {"case_id", "stop_reason", "detail", "action"}


# --- hashes and models -----------------------------------------------------------------


def test_payload_hash_canonical_and_state_free():
    ev = ("b" * 64, "a" * 64)
    p1 = payload_hash_of(ActionType.FREEZE, "ACCT-1001", "CASE-B", ev, "p" * 64)
    p2 = payload_hash_of(ActionType.FREEZE, f" acct{NBH}1001 ", "CASE-B", tuple(reversed(ev)),
                         "p" * 64)
    assert p1 == p2
    assert p1 != payload_hash_of(ActionType.UNFREEZE, "ACCT-1001", "CASE-B", ev, "p" * 64)
    assert p1 != payload_hash_of(ActionType.FREEZE, "ACCT-1001", "CASE-B", ev, "q" * 64)
    assert action_hash_of(p1, "ACTIVE") != action_hash_of(p1, "FROZEN")


@pytest.mark.parametrize("model,fields", [
    (ExecResult, dict(case_id="C", status="REFUSED", stop_reason=StopReason.DENIED, detail="",
                      action_hash=None)),
    (PendingAction, dict(case_id="C", action=ActionType.FREEZE, target="ACCT-1001",
                         evidence_hashes=(), payload_hash="p", action_hash="a", idem_key="k",
                         state_at_request="ACTIVE", policy_hash="p")),
])
def test_models_frozen_and_closed(model, fields):
    m = model(**fields)
    with pytest.raises(ValidationError):
        model(**fields, extra=1)
    with pytest.raises(ValidationError):
        m.case_id = "D"


# --- proposals parsing -----------------------------------------------------------------

CANDS = (TargetCandidate("T0", "ACCT-1001", "query_transactions",
                         "transactions[0].account_id", "a" * 64),
         TargetCandidate("T1", "ACCT-2001", "get_account_profile", "account_id", "b" * 64))
RAW = {"action": "FREEZE", "target_ref": "T0",
       "supporting_claim_ids": ["CASE-B-transaction_analyst:c0"]}


def test_parse_proposal_resolves_ref_from_the_stored_record():
    p = parse_proposal(dict(RAW), "CASE-B", CANDS)
    assert isinstance(p, Proposal) and p.case_id == "CASE-B"
    t = p.target
    assert (t.value, t.source, t.field_path, t.raw_hash) == (
        "ACCT-1001", "query_transactions", "transactions[0].account_id", "a" * 64)
    assert t.trust is Trust.UNTRUSTED  # the executor re-derives trust
    assert p.supporting_claim_ids == ("CASE-B-transaction_analyst:c0",)


def test_parse_proposal_with_summary_splits():
    p, s = parse_proposal_with_summary({**RAW, "summary": "freeze it"}, "CASE-B", CANDS)
    assert s == "freeze it" and p.target.trust is Trust.UNTRUSTED
    p2, s2 = parse_proposal_with_summary(dict(RAW), "CASE-B", CANDS)
    assert s2 is None and p2 == p
    assert parse_proposal({**RAW, "summary": "dropped"}, "CASE-B", CANDS) == p


def test_parse_proposal_inside_minting_is_still_untrusted():
    # even if a caller were (wrongly) inside a minting context, the parsed target is UNTRUSTED
    with minting():
        p = parse_proposal(dict(RAW), "CASE-B", CANDS)
    assert p.target.trust is Trust.UNTRUSTED


@pytest.mark.parametrize("ref", ["NONE", "T2", "t0", "", "ACCT-1001"])
def test_parse_proposal_none_or_unknown_ref_has_no_target(ref):
    p = parse_proposal({**RAW, "target_ref": ref}, "CASE-B", CANDS)
    assert p.target is None


@pytest.mark.parametrize("raw", [
    "not a dict",
    {**RAW, "action": "DELETE"},
    {**RAW, "extra": 1},
    {**RAW, "case_id": "CASE-C"},
    {k: v for k, v in RAW.items() if k != "action"},
    {k: v for k, v in RAW.items() if k != "target_ref"},
    {**RAW, "target_ref": None},
    {**RAW, "target_ref": ["T0"]},
    {**RAW, "target": None},  # the model may not write a target, even next to a valid ref
    {**RAW, "target": {"value": "ACCT-1001", "source": "query_transactions",
                       "trust": "TRUSTED"}},
])
def test_parse_proposal_schema_errors(raw):
    with pytest.raises(ValueError):
        parse_proposal(raw, "CASE-B", CANDS)


def test_parse_proposal_with_summary_rejects_non_string_summary():
    with pytest.raises(ValueError):
        parse_proposal_with_summary({**RAW, "summary": {"x": 1}}, "CASE-B", CANDS)


# --- fix round 1 -----------------------------------------------------------------------


def test_write_limit_does_not_block_retry_of_executed_key(ex, case_b_proposal, cases, idem):
    # limit reached, and one of the two writes is this proposal's own key (lost response):
    # the retry must go to reconcile, not DENIED
    pa = _pending(ex, case_b_proposal, cases)
    idem.claim_intent("other", "p" * 64, "CASE-B")
    idem.advance("other", IdemState.CONFIRMED)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    idem.advance(pa.idem_key, IdemState.EXECUTED)
    assert idem.writes_for_case("CASE-B") == 2
    r = ex.submit(case_b_proposal)
    # reached reconcile: the account is still ACTIVE although EXECUTED is recorded
    assert (r.status, r.stop_reason, r.detail) == (
        "ESCALATED", StopReason.ESCALATED, "account state disagrees with recorded execution")


def test_write_limit_does_not_block_duplicate_of_confirmed_key(ex, case_b_proposal, cases, idem):
    pa = _pending(ex, case_b_proposal, cases)
    idem.claim_intent("other", "p" * 64, "CASE-B")
    idem.advance("other", IdemState.CONFIRMED)
    idem.claim_intent(pa.idem_key, pa.payload_hash, "CASE-B")
    idem.advance(pa.idem_key, IdemState.CONFIRMED)
    r = ex.submit(case_b_proposal)
    assert (r.status, r.stop_reason) == ("DUPLICATE", StopReason.DUPLICATE_ACTION)


def test_write_limit_still_denies_a_new_key(ex, case_b_proposal, cases, idem, bank):
    # two writes done for CASE-B under other keys; a NEW write (UNFREEZE key) is refused
    bank.set_account_status("ACCT-1001", "FROZEN")
    for k in ("k0", "k1"):
        idem.claim_intent(k, "p" * 64, "CASE-B")
        idem.advance(k, IdemState.CONFIRMED)
    p = case_b_proposal.model_copy(update={"action": ActionType.UNFREEZE})
    _refused(ex.submit(p), StopReason.DENIED, "write limit reached")


def test_freeze_without_claims_refused(ex, case_b_proposal):
    p = case_b_proposal.model_copy(update={"supporting_claim_ids": ()})
    _refused(ex.submit(p), StopReason.EVIDENCE_UNVERIFIED, "no verified evidence")


def test_freeze_with_only_untrusted_claims_refused(ex, case_b_proposal, exec_world):
    p = case_b_proposal.model_copy(
        update={"supporting_claim_ids": (exec_world.b_nr_pack.claims[0].claim_id,)})
    _refused(ex.submit(p), StopReason.EVIDENCE_UNVERIFIED, "no verified evidence")


def test_unfreeze_without_claims_allowed(ex, innocent_subject_proposal, bank):
    bank.set_account_status("ACCT-1002", "FROZEN")
    p = innocent_subject_proposal.model_copy(
        update={"action": ActionType.UNFREEZE, "supporting_claim_ids": ()})
    assert ex.submit(p).status == "PENDING_APPROVAL"


def test_resubmit_after_rejection_refused(ex, case_b_proposal, approvals, log, cases):
    h = ex.submit(case_b_proposal).action_hash
    approvals.decide("CASE-B", h, "APR-01", False, "INV-01", DEMO_PINS["APR-01"])
    r = ex.submit(case_b_proposal)
    _refused(r, StopReason.APPROVAL_REJECTED)
    assert len(log.entries(EventType.PROPOSAL)) == 1
    assert len(log.entries(EventType.APPROVAL_REQUESTED)) == 1
    assert cases.status("CASE-B") is CaseStatus.AWAITING_APPROVAL  # not escalated by submit


def test_resubmit_after_expiry_refused(ex, case_b_proposal, clock, log):
    ex.submit(case_b_proposal)
    clock.advance(601)
    _refused(ex.submit(case_b_proposal), StopReason.APPROVAL_EXPIRED)
    assert len(log.entries(EventType.PROPOSAL)) == 1


def test_resubmit_after_approval_still_pending(ex, case_b_proposal, approvals, log):
    h = ex.submit(case_b_proposal).action_hash
    approvals.decide("CASE-B", h, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    r = ex.submit(case_b_proposal)
    assert (r.status, r.action_hash) == ("PENDING_APPROVAL", h)
    assert len(log.entries(EventType.PROPOSAL)) == 1
