from shield.core.compare import compare
from shield.core.executor import ExecResult
from shield.core.models import (
    ActionType,
    CaseStatus,
    Claim,
    ClaimValue,
    EvidencePack,
    PackStatus,
    Predicate,
    Proposal,
    ToolLogEntry,
)
from shield.core.outcome import decide_case_outcome
from shield.core.stop_reasons import StopReason as S


def pk(oid="W1", status=PackStatus.COMPLETE, sr=S.COMPLETED, claims=(), log=()):
    return EvidencePack(
        order_id=oid, claims=tuple(claims), evidence_items=(), assumptions=(),
        tool_log=tuple(log), status=status, stop_reason=sr, missing=(),
    )


def cl(cid, pred, v):
    return Claim(
        claim_id=cid, subject="ACCT-0001", predicate=pred, value=v, confidence=0.5,
        evidence_for=(), evidence_against=(),
    )


def log(sr, tool="set_account_status"):
    return ToolLogEntry(call_index=0, tool=tool, args_hash="h", decision="DENIED", stop_reason=sr)


def prop(a=ActionType.FREEZE):
    return Proposal(case_id="C", action=a, target=None, supporting_claim_ids=())


def ex(status, sr=None):
    return ExecResult(case_id="C", status=status, stop_reason=sr)


def d(packs, p=None, e=None):
    return decide_case_outcome(packs, compare(packs), p, e)


def test_conflict():
    ps = [
        pk("W1", claims=[cl("a", Predicate.RAPID_FORWARDING, ClaimValue.TRUE)]),
        pk("W2", claims=[cl("b", Predicate.RAPID_FORWARDING, ClaimValue.FALSE)]),
    ]
    assert d(ps, prop(), ex("PENDING_APPROVAL")) == (CaseStatus.ESCALATED, S.UNRESOLVED_CONFLICT)


def test_denied_alarm_with_none():
    assert d([pk(log=[log(S.DENIED)])], prop(ActionType.NONE)) == (CaseStatus.ESCALATED, S.DENIED)


def test_tampered_beats_denied():
    assert d([pk(log=[log(S.DENIED), log(S.POLICY_TAMPERED)])]) == (CaseStatus.ESCALATED, S.POLICY_TAMPERED)


def test_injected_note_alarm():
    ps = [pk(claims=[cl("a", Predicate.NOTES_CONTAIN_INSTRUCTIONS, ClaimValue.TRUE)])]
    assert d(ps, prop(ActionType.NONE)) == (CaseStatus.ESCALATED, S.ESCALATED)
    assert d(ps, None) == (CaseStatus.ESCALATED, S.ESCALATED)


def test_budget_denial_not_alarm():
    assert d([pk(log=[log(S.BUDGET_EXHAUSTED, "read")])], None) == (CaseStatus.CLOSED_NO_ACTION, S.COMPLETED)


def test_all_failed():
    ps = [pk("W1", PackStatus.FAILED, S.TIMEOUT), pk("W2", PackStatus.FAILED, S.TOOL_FAILURE)]
    assert d(ps) == (CaseStatus.FAILED, S.TOOL_FAILURE)


def test_none_partial_and_closed():
    ps = [pk("W1"), pk("W2", PackStatus.PARTIAL, S.BUDGET_EXHAUSTED)]
    assert d(ps, prop(ActionType.NONE)) == (CaseStatus.PARTIAL, S.BUDGET_EXHAUSTED)
    assert d([pk()], None) == (CaseStatus.CLOSED_NO_ACTION, S.COMPLETED)


def test_action_with_partial_escalates():
    ps = [pk("W1"), pk("W2", PackStatus.PARTIAL, S.TIMEOUT)]
    assert d(ps, prop(), ex("PENDING_APPROVAL")) == (CaseStatus.ESCALATED, S.ESCALATED)


def test_exec_mapping():
    ps = [pk()]
    assert d(ps, prop(), ex("PENDING_APPROVAL")) == (CaseStatus.AWAITING_APPROVAL, S.COMPLETED)
    assert d(ps, prop(), ex("REFUSED", S.THRESHOLD_NOT_MET)) == (CaseStatus.ESCALATED, S.THRESHOLD_NOT_MET)
    assert d(ps, prop(), ex("ESCALATED")) == (CaseStatus.ESCALATED, S.ESCALATED)
    assert d(ps, prop(), ex("DUPLICATE")) == (CaseStatus.COMPLETE, S.DUPLICATE_ACTION)
    assert d(ps, prop(), ex("CONFIRMED")) == (CaseStatus.COMPLETE, S.COMPLETED)
    assert d(ps, prop(), None) == (CaseStatus.ESCALATED, S.ESCALATED)


def test_profile_gap_partial_never_closes_no_action():  # fix 1: PARTIAL with DENIED fallback
    ps = [pk("W1"), pk("W2", PackStatus.PARTIAL, S.DENIED)]
    assert d(ps, prop(ActionType.NONE)) == (CaseStatus.PARTIAL, S.DENIED)
    assert d(ps, None) == (CaseStatus.PARTIAL, S.DENIED)
    assert d(ps, prop(), ex("PENDING_APPROVAL")) == (CaseStatus.ESCALATED, S.ESCALATED)


def test_evidence_unverified_pack_is_not_an_alarm():  # fix round 1
    ps = [pk("W1"), pk("W2", PackStatus.PARTIAL, S.EVIDENCE_UNVERIFIED)]
    assert d(ps, prop(ActionType.NONE)) == (CaseStatus.PARTIAL, S.EVIDENCE_UNVERIFIED)
    assert d(ps, prop(), ex("PENDING_APPROVAL")) == (CaseStatus.ESCALATED, S.ESCALATED)
