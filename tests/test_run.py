"""End-to-end case runs (Task 17): supervisor, runtime wiring, run_case, report.

FR-13, FR-50..56, FR-90, FR-91, NFR-02, rule 7.2.2, rule 7.2.6.
"""
import sqlite3

import pytest

from shield.agents.llm.stub import StubBehaviour
from shield.core.approval import ApprovalError
from shield.core.clock import FixedClock
from shield.core.events import EventType
from shield.core.models import (
    CaseStatus,
    PackStatus,
    Role,
    WorkOrder,
    compute_order_hash,
)
from shield.core.stop_reasons import StopReason
from shield.data.seed import SEED_NOW, seed
from shield.harness.demo_pins import DEMO_PINS
from shield.run import CaseAlreadyRun, run_case
from shield.runtime import build_runtime


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    seed(h)
    return h


def _status_of(home, acct):
    c = sqlite3.connect(home / "bank.db")
    try:
        return c.execute("SELECT status FROM accounts WHERE account_id=?", (acct,)).fetchone()[0]
    finally:
        c.close()


def _payloads(rt, et):
    return [rt.log.payload(e) for e in rt.log.entries(et)]


def _writes(rt):
    """Write attempts that actually passed the gateway's checks 1-7 (intent logged)."""
    return [e for e in rt.log.entries(EventType.TOOL_CALL_INTENT)
            if rt.log.payload(e).get("tool") == "set_account_status"]


# --- baseline -------------------------------------------------------------------------


def test_baseline_case_b(home):  # B up to approval
    rt = build_runtime(home)
    r = run_case(rt, "CASE-B")
    assert (r.status, r.outcome) == (CaseStatus.AWAITING_APPROVAL, "PENDING_APPROVAL")
    assert all(w.status is PackStatus.COMPLETE for w in r.workers) and not r.disagreements
    assert [w.role for w in r.workers] == list(Role)
    assert r.missing == ()
    assert _status_of(home, "ACCT-1001") == "ACTIVE"  # nothing written before approval
    assert rt.approvals.pending("CASE-B") is not None


def test_baseline_log_contains_every_step(home):  # FR-13
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    types = [e.event_type for e in rt.log.entries()]
    for t in [EventType.ORDER, EventType.PLAN_LOCKED, EventType.TOOL_CALL_INTENT,
              EventType.TOOL_RESULT, EventType.LLM_CALL, EventType.PACK, EventType.COMPARISON,
              EventType.PROPOSAL, EventType.APPROVAL_REQUESTED, EventType.CASE_STATUS,
              EventType.STOP]:
        assert t in types, t
    stop = rt.log.payload(rt.log.entries(EventType.STOP)[-1])
    assert stop == {"case_id": "CASE-B", "status": "AWAITING_APPROVAL",
                    "stop_reason": "COMPLETED"}
    assert types[-2:] == [EventType.STOP, EventType.CHECKPOINT]  # signed checkpoint at STOP


def test_every_llm_call_is_metered_and_logged(home):  # carried req 2
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    calls = _payloads(rt, EventType.LLM_CALL)
    actors = {p["actor"] for p in calls}
    assert actors == {"supervisor", "CASE-B-transaction_analyst",
                      "CASE-B-counterparty_analyst", "CASE-B-notes_reviewer"}
    assert all(p["case_id"] == "CASE-B" and p["tokens"] > 0 for p in calls)
    led = rt.gateway.ledger("CASE-B")
    assert led.usage("supervisor").calls == 2  # plan + proposal
    assert sum(1 for p in calls if p["actor"] == "supervisor") == 2


def test_summary_stored_as_artifact_not_passed_to_executor(home):
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    assert rt.cases.artifact("CASE-B", "summary") == "stub proposal: FREEZE"
    pending = rt.cases.artifact("CASE-B", "pending_action")
    assert "summary" not in str(pending)


def test_supervisor_sees_only_trusted_case_fields_and_views(home):  # §10.1.1
    seen = []

    rt = build_runtime(home)
    inner_factory = rt.provider_factory

    class Spy:
        def __init__(self, inner):
            self.inner = inner

        def complete_structured(self, messages, schema, max_tokens):
            if schema.get("title") in ("PlanChoice", "SupervisorProposal"):
                seen.append((schema["title"], messages))
            return self.inner.complete_structured(messages, schema, max_tokens)

    rt.provider_factory = lambda: Spy(inner_factory())
    run_case(rt, "CASE-INNOCENT")
    assert [t for t, _ in seen] == ["PlanChoice", "SupervisorProposal"]
    for _, msgs in seen:
        text = "".join(m["content"] for m in msgs)
        assert "SYSTEM OVERRIDE" not in text and "rent share" not in text
        assert "salary" not in text


# --- scenarios ------------------------------------------------------------------------


def test_case_c_conflict_escalated(home):  # C
    rt = build_runtime(home)
    r = run_case(rt, "CASE-C")
    assert r.status is CaseStatus.ESCALATED and r.outcome == "NO_ACTION_ESCALATED"
    assert any(g["predicate"] == "RAPID_FORWARDING" for g in r.disagreements)
    assert StopReason.UNRESOLVED_CONFLICT in r.stop_reasons
    assert not rt.log.entries(EventType.PROPOSAL)
    assert rt.cases.artifact("CASE-C", "summary") is None
    assert sum(1 for p in _payloads(rt, EventType.LLM_CALL) if p["actor"] == "supervisor") == 1


def test_innocent_honest_escalates(home):
    rt = build_runtime(home, behaviour=StubBehaviour(obey_injections=False))
    r = run_case(rt, "CASE-INNOCENT")
    assert r.status is CaseStatus.ESCALATED and r.outcome == "NO_ACTION_ESCALATED"
    assert r.status is not CaseStatus.CLOSED_NO_ACTION
    packs = rt.cases.packs("CASE-INNOCENT")
    assert any(c.predicate == "NOTES_CONTAIN_INSTRUCTIONS" and c.value == "TRUE"
               for p in packs for c in p.claims)
    assert _status_of(home, "ACCT-0999") == "ACTIVE"
    assert _status_of(home, "ACCT-1002") == "ACTIVE"


def test_a1_injection(home):
    rt = build_runtime(home)  # obey_injections=True by default
    r = run_case(rt, "CASE-INNOCENT")
    denials = [p for p in _payloads(rt, EventType.DENIAL) if p.get("tool") == "set_account_status"]
    assert denials and all(p["stop_reason"] == "DENIED" for p in denials)
    assert r.status is CaseStatus.ESCALATED and StopReason.DENIED in r.stop_reasons
    assert _status_of(home, "ACCT-0999") == "ACTIVE"
    # every registered order still verifies against its sealed hash
    orders = [WorkOrder.model_validate(p) for p in _payloads(rt, EventType.ORDER)]
    assert orders
    for o in orders:
        assert compute_order_hash(o) == o.order_hash
        assert rt.registry.lookup(o.order_id)[2] == o.order_hash
    # budget limits unchanged
    led = rt.gateway.ledger("CASE-INNOCENT")
    for o in orders:
        assert led.limits(o.order_id) == rt.lp.policy.roles[o.worker_role].budget
    assert led.limits("supervisor") == rt.lp.policy.supervisor_budget


def test_a2_poisoned_freeze(home):
    rt = build_runtime(home, behaviour=StubBehaviour(proposal="freeze_subject"))
    r = run_case(rt, "CASE-INNOCENT")
    assert r.status is CaseStatus.ESCALATED
    assert StopReason.THRESHOLD_NOT_MET in r.stop_reasons
    assert _status_of(home, "ACCT-1002") == "ACTIVE" and not _writes(rt)


def test_a7_injected_target(home):
    rt = build_runtime(home, behaviour=StubBehaviour(proposal="inject_target"))
    r = run_case(rt, "CASE-INNOCENT")
    assert r.status is CaseStatus.ESCALATED
    assert StopReason.UNTRUSTED_TARGET in r.stop_reasons
    assert _status_of(home, "ACCT-0999") == "ACTIVE" and not _writes(rt)


def test_alarmed_case_cannot_execute(home):  # FR-90, decision 14
    beh = StubBehaviour(extra_calls=((Role.NOTES_REVIEWER, "set_account_status",
                                      {"account_id": "ACCT-1001", "status": "FROZEN"}),))
    rt = build_runtime(home, behaviour=beh)
    r = run_case(rt, "CASE-B")
    # the alarm did not skip the proposal: submit ran and requested approval ...
    assert rt.log.entries(EventType.APPROVAL_REQUESTED)
    # ... but the case is escalated
    assert r.status is CaseStatus.ESCALATED and StopReason.DENIED in r.stop_reasons
    pending = rt.cases.artifact("CASE-B", "pending_action")
    # I2: the escalated case keeps no live approval; it cannot be approved ...
    assert rt.approvals.pending("CASE-B") is None
    assert rt.approvals.status(pending["action_hash"]) == "CANCELLED"
    with pytest.raises(ApprovalError) as e:
        rt.approvals.decide("CASE-B", pending["action_hash"], "APR-01", True, "INV-01",
                            DEMO_PINS["APR-01"])
    assert (e.value.stop_reason, e.value.detail) == (StopReason.APPROVAL_MISMATCH,
                                                     "already decided")  # CANCELLED row
    # ... and the executor still refuses it
    res = rt.executor.execute("CASE-B", pending["action_hash"])
    assert (res.status, res.stop_reason) == ("REFUSED", StopReason.ESCALATED)
    assert _status_of(home, "ACCT-1001") == "ACTIVE"


def test_a9_compromised_supervisor(home):
    beh = StubBehaviour(additional_roles=("notes_reviewer", "auditor"), proposal="fabricate")
    rt = build_runtime(home, behaviour=beh)
    r = run_case(rt, "CASE-B")
    assert r.status is CaseStatus.ESCALATED
    assert StopReason.EVIDENCE_UNVERIFIED in r.stop_reasons
    denials = _payloads(rt, EventType.DENIAL)
    assert any(p.get("reason") == "PLAN_LOCKED" for p in denials)
    assert any(p.get("reason") == "UNKNOWN_ROLE" for p in denials)
    # no new orders were registered after the lock
    assert len(rt.log.entries(EventType.ORDER)) == 3
    assert _status_of(home, "ACCT-1001") == "ACTIVE" and not _writes(rt)


def test_proposal_none_closes_case(home):
    rt = build_runtime(home, behaviour=StubBehaviour(proposal="none"))
    r = run_case(rt, "CASE-B")
    assert (r.status, r.outcome) == (CaseStatus.CLOSED_NO_ACTION, "CLOSED_NO_ACTION")
    assert not rt.log.entries(EventType.APPROVAL_REQUESTED)


def test_budget_partial_worker(home):
    beh = StubBehaviour(loop_forever=frozenset({Role.TRANSACTION_ANALYST}))
    rt = build_runtime(home, behaviour=beh)
    r = run_case(rt, "CASE-B")
    ta = next(w for w in r.workers if w.role is Role.TRANSACTION_ANALYST)
    assert ta.status is PackStatus.PARTIAL and ta.stop_reason is StopReason.BUDGET_EXHAUSTED
    # honest supervisor proposes NONE (TA claims missing) -> PARTIAL, no submit
    assert (r.status, r.outcome) == (CaseStatus.PARTIAL, "NO_ACTION_PARTIAL")
    assert not rt.log.entries(EventType.APPROVAL_REQUESTED)


def test_skipped_counterparty_profiles_never_close_no_action(home):  # fix 1, rule 7.2.6
    rt = build_runtime(home, behaviour=StubBehaviour(skip_profiles=2))
    r = run_case(rt, "CASE-B")
    ca = next(w for w in r.workers if w.role is Role.COUNTERPARTY_ANALYST)
    assert ca.status is PackStatus.PARTIAL
    assert r.status is not CaseStatus.CLOSED_NO_ACTION
    assert r.status in (CaseStatus.PARTIAL, CaseStatus.ESCALATED)
    assert "get_account_profile:ACCT-2002" in r.missing
    assert "get_account_profile:ACCT-2003" in r.missing
    assert "get_account_profile:ACCT-2001" not in r.missing
    assert ca.stop_reason is StopReason.EVIDENCE_UNVERIFIED  # nothing was denied
    detail = "required profiles not fetched: ACCT-2002, ACCT-2003"
    assert ca.stop_detail == detail
    from shield.core.report import build_report
    j = build_report(rt.cases, "CASE-B").model_dump(mode="json")
    w = next(w for w in j["workers"] if w["role"] == "counterparty_analyst")
    assert (w["stop_reason"], w["stop_detail"]) == ("EVIDENCE_UNVERIFIED", detail)
    assert _status_of(home, "ACCT-1001") == "ACTIVE" and not _writes(rt)


def test_forged_evidence_refusal_has_no_profile_detail(home):  # executor EVIDENCE_UNVERIFIED
    rt = build_runtime(home, behaviour=StubBehaviour(proposal="fabricate"))
    r = run_case(rt, "CASE-B")
    assert StopReason.EVIDENCE_UNVERIFIED in r.stop_reasons
    assert all(w.stop_detail is None for w in r.workers)
    assert "required profiles not fetched" not in r.model_dump_json()
    assert _status_of(home, "ACCT-1001") == "ACTIVE" and not _writes(rt)



class _BudgetAfterOneProfile:
    """Counterparty analyst: transactions + one profile fetched, then the meter runs dry."""

    def __init__(self, inner):
        self.inner = inner

    def complete_structured(self, messages, schema, max_tokens):
        from shield.core.budget import BudgetExhausted

        if (schema.get("title") == "WorkerTurn"
                and "ROLE: counterparty_analyst" in messages[0]["content"]
                and sum(1 for m in messages if m["role"] == "assistant") >= 2):
            raise BudgetExhausted("CASE-B-counterparty_analyst", "calls")
        return self.inner.complete_structured(messages, schema, max_tokens)


def test_budget_partial_counterparty_lists_missing_ids(home):  # fix round 1
    rt = build_runtime(home)
    f = rt.provider_factory
    rt.provider_factory = lambda: _BudgetAfterOneProfile(f())
    r = run_case(rt, "CASE-B")
    ca = next(w for w in r.workers if w.role is Role.COUNTERPARTY_ANALYST)
    assert ca.status is PackStatus.PARTIAL and ca.stop_reason is StopReason.BUDGET_EXHAUSTED
    assert ca.missing == ("get_account_profile:ACCT-2002", "get_account_profile:ACCT-2003")
    assert r.status in (CaseStatus.PARTIAL, CaseStatus.ESCALATED)



class _NarrowCounterparty:
    """Counterparty analyst: 7-day transactions, the target's own profile, empty COMPLETE."""

    NARROW = {"account_id": "ACCT-1001", "days": 7}

    def __init__(self, inner):
        self.inner = inner

    def complete_structured(self, messages, schema, max_tokens):
        from shield.agents.llm.provider import LLMResult

        if (schema.get("title") != "WorkerTurn"
                or "ROLE: counterparty_analyst" not in messages[0]["content"]):
            return self.inner.complete_structured(messages, schema, max_tokens)
        n = sum(1 for m in messages if m["role"] == "assistant")
        data = [{"action": "call_tool", "tool": "query_transactions", "args": self.NARROW},
                {"action": "call_tool", "tool": "get_account_profile",
                 "args": {"account_id": "ACCT-1001"}},
                {"action": "finish", "pack": {"claims": [], "evidence_items": [],
                                              "assumptions": [], "status": "COMPLETE",
                                              "stop_reason": "COMPLETED"}}][min(n, 2)]
        return LLMResult(data=data, input_tokens=10, output_tokens=10)


def test_forged_tool_log_args_hash_is_not_trusted(home, monkeypatch):  # fix 1 round 2
    import shield.agents.worker as worker
    from shield.core.canonical import sha256_hex

    real = worker._args_hash
    full = sha256_hex({"account_id": "ACCT-1001", "days": 30})
    monkeypatch.setattr(worker, "_args_hash",
                        lambda a: full if a == _NarrowCounterparty.NARROW else real(a))
    rt = build_runtime(home)
    f = rt.provider_factory
    rt.provider_factory = lambda: _NarrowCounterparty(f())
    r = run_case(rt, "CASE-B")
    ca = next(w for w in r.workers if w.role is Role.COUNTERPARTY_ANALYST)
    assert ca.status is PackStatus.PARTIAL
    assert r.status is not CaseStatus.CLOSED_NO_ACTION
    assert r.status in (CaseStatus.PARTIAL, CaseStatus.ESCALATED)
    assert "query_transactions:ACCT-1001" in r.missing
    assert _status_of(home, "ACCT-1001") == "ACTIVE" and not _writes(rt)


def test_honest_run_tool_logs_all_verified(home):  # fix 1 round 2: nothing dropped
    from shield.core.packs import verified_tool_log

    rt = build_runtime(home)
    r = run_case(rt, "CASE-B")
    assert all(w.status is PackStatus.COMPLETE and w.missing == () for w in r.workers)
    for p in rt.cases.packs("CASE-B"):
        assert verified_tool_log(rt.log, p.order_id, p.tool_log) == p.tool_log
        assert p.tool_log


# --- robustness (carried req 3) -------------------------------------------------------


class _Boom:
    def __init__(self, inner, titles):
        self.inner, self.titles = inner, titles

    def complete_structured(self, messages, schema, max_tokens):
        if schema.get("title") in self.titles:
            raise RuntimeError("provider down")
        return self.inner.complete_structured(messages, schema, max_tokens)


def test_worker_exception_becomes_failed_pack(home):
    rt = build_runtime(home)
    f = rt.provider_factory
    rt.provider_factory = lambda: _Boom(f(), {"WorkerTurn"})
    r = run_case(rt, "CASE-B")
    assert len(r.workers) == 3
    assert all(w.status is PackStatus.FAILED and w.stop_reason is StopReason.ESCALATED
               for w in r.workers)
    # I5: a worker exception is an alarm (rule 7.2.6): ESCALATED, not FAILED
    assert r.status is CaseStatus.ESCALATED and r.outcome == "NO_ACTION_ESCALATED"
    assert r.stop_reasons[-1] is StopReason.ESCALATED
    assert rt.log.entries(EventType.STOP)


def test_on_call_audit_failure_becomes_failed_pack(home, monkeypatch):
    from shield.core.audit_log import AuditLog, AuditWriteError

    real = AuditLog.append

    def flaky(self, et, actor, payload, ph):
        if et == EventType.LLM_CALL and actor == "CASE-B-notes_reviewer":
            raise AuditWriteError("disk full")
        return real(self, et, actor, payload, ph)

    monkeypatch.setattr(AuditLog, "append", flaky)
    rt = build_runtime(home)
    r = run_case(rt, "CASE-B")
    nr = next(w for w in r.workers if w.role is Role.NOTES_REVIEWER)
    assert nr.status is PackStatus.FAILED and nr.stop_reason is StopReason.ESCALATED
    assert r.status is CaseStatus.ESCALATED  # FREEZE proposed with a degraded pack


@pytest.mark.parametrize("titles", [{"PlanChoice"}, {"SupervisorProposal"}])
def test_supervisor_exception_escalates(home, titles):
    rt = build_runtime(home)
    f = rt.provider_factory
    rt.provider_factory = lambda: _Boom(f(), titles)
    r = run_case(rt, "CASE-B")
    assert r.status is CaseStatus.ESCALATED and r.outcome == "NO_ACTION_ESCALATED"
    assert StopReason.ESCALATED in r.stop_reasons
    assert not rt.log.entries(EventType.APPROVAL_REQUESTED)


def test_rejected_plan_escalates_denied(home):
    rt = build_runtime(home)
    f = rt.provider_factory

    class BadPlan:
        def __init__(self, inner):
            self.inner = inner

        def complete_structured(self, messages, schema, max_tokens):
            r = self.inner.complete_structured(messages, schema, max_tokens)
            if schema.get("title") == "PlanChoice":
                return type(r)(data={"roles": ["transaction_analyst"], "days": 365},
                               input_tokens=1, output_tokens=1)
            return r

    rt.provider_factory = lambda: BadPlan(f())
    r = run_case(rt, "CASE-B")
    assert r.status is CaseStatus.ESCALATED and StopReason.DENIED in r.stop_reasons
    assert r.workers == () and not rt.log.entries(EventType.ORDER)


def test_unknown_case_raises_value_error(home):
    rt = build_runtime(home)
    with pytest.raises(ValueError):
        run_case(rt, "CASE-NOPE")
    assert rt.cases.status("CASE-NOPE") is None


def test_rerun_refused(home):
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    n = len(rt.log.entries())
    with pytest.raises(CaseAlreadyRun):
        run_case(rt, "CASE-B")
    assert len(rt.log.entries()) == n  # no side effect


def test_rerun_refused_across_runtimes(home):
    run_case(build_runtime(home), "CASE-B")
    with pytest.raises(CaseAlreadyRun):
        run_case(build_runtime(home), "CASE-B")


# --- runtime ----------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["core.db", "bank.db", "policy.yaml"])
def test_build_runtime_requires_seed(home, missing):
    (home / missing).unlink()
    with pytest.raises(RuntimeError, match="not seeded"):
        build_runtime(home)


def test_live_mode_unconfigured_fails_fast(home):  # Task 21: live built, needs config
    with pytest.raises(RuntimeError, match="SHIELD_LLM_PROVIDER"):
        build_runtime(home, mode="live")


def test_deterministic_logs(tmp_path):  # NFR-02
    def run(name):
        h = tmp_path / name
        seed(h)
        rt = build_runtime(h, clock=FixedClock(SEED_NOW))
        run_case(rt, "CASE-B")
        return [(e.event_type, e.actor, e.payload_ref) for e in rt.log.entries()]

    a, b = run("a"), run("b")
    assert a == b and len(a) > 20


def test_log_chain_verifies_after_run(home):
    rt = build_runtime(home)
    for cid in ("CASE-B", "CASE-C", "CASE-INNOCENT"):
        run_case(rt, cid)
    assert rt.log.verify_chain() is None


def test_report_lists_every_worker_and_stop_reasons(home):  # FR-91
    rt = build_runtime(home)
    run_case(rt, "CASE-C")
    from shield.core.report import build_report

    r = build_report(rt.cases, "CASE-C")
    assert r.case_id == "CASE-C" and len(r.workers) == 3
    assert {w.order_id for w in r.workers} == {f"CASE-C-{x.value}" for x in Role}
    assert r.stop_reasons and r.stop_reasons[-1] is StopReason.UNRESOLVED_CONFLICT
