"""Final whole-branch review fixes: I1-I5 and the minors that need a test."""
import json
import sqlite3

import pytest
from typer.testing import CliRunner

from shield.agents.llm.stub import StubBehaviour
from shield.cli import app
from shield.core.approval import ApprovalError
from shield.core.cases import CaseStore
from shield.core.events import EventType
from shield.core.models import CaseStatus, Role
from shield.core.stop_reasons import StopReason
from shield.data.seed import seed
from shield.harness.demo_pins import DEMO_PINS
from shield.run import run_case
from shield.runtime import build_runtime

runner = CliRunner()
WRITE_ATTEMPT = ((Role.NOTES_REVIEWER, "set_account_status",
                  {"account_id": "ACCT-1001", "status": "FROZEN"}),)


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    seed(h)
    return h


@pytest.fixture
def inv(tmp_path):
    home = tmp_path / "cli"

    def _inv(*args, **kw):
        return runner.invoke(app, ["--home", str(home), *args], **kw)
    _inv.home = home
    return _inv


def _clean(r):
    assert r.exception is None or isinstance(r.exception, SystemExit), r.exception
    assert "Traceback" not in r.output


def _bank_status(home, acct="ACCT-1001"):
    c = sqlite3.connect(home / "bank.db")
    try:
        return c.execute("SELECT status FROM accounts WHERE account_id=?", (acct,)).fetchone()[0]
    finally:
        c.close()


def _writes(rt):
    return [e for e in rt.log.entries(EventType.TOOL_CALL_INTENT)
            if rt.log.payload(e).get("tool") == "set_account_status"
            and rt.log.payload(e).get("order_id") is None]


def _json_report(inv, case="CASE-B"):
    r = inv("report", "--case", case, "--json")
    assert r.exit_code == 0, r.output
    return json.loads(r.output)


# --- I1: double fault on the alarm path ------------------------------------------------


def _fail_final_escalation(monkeypatch):
    real = CaseStore.set_status

    def flaky(self, case_id, status, reason, detail=""):
        if status is CaseStatus.ESCALATED:
            raise RuntimeError("audit write failed")
        return real(self, case_id, status, reason, detail)
    monkeypatch.setattr(CaseStore, "set_status", flaky)


def test_i1_failed_final_escalation_cannot_be_approved(home, monkeypatch):
    _fail_final_escalation(monkeypatch)
    rt = build_runtime(home, behaviour=StubBehaviour(extra_calls=WRITE_ATTEMPT))
    run_case(rt, "CASE-B")
    assert rt.log.entries(EventType.APPROVAL_REQUESTED)
    h = rt.cases.artifact("CASE-B", "pending_action")["action_hash"]
    assert rt.approvals.pending("CASE-B") is None  # the open approval was cancelled
    with pytest.raises(ApprovalError) as e:
        rt.approvals.decide("CASE-B", h, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    assert (e.value.stop_reason, e.value.detail) == (StopReason.APPROVAL_MISMATCH,
                                                     "already decided")  # CANCELLED row
    res = rt.executor.execute("CASE-B", h)
    assert res.status == "REFUSED"
    assert _bank_status(home) == "ACTIVE" and not _writes(rt)


def test_i1_executor_refuses_alarmed_case_even_if_cancel_also_failed(home, monkeypatch):
    from shield.core.approval import ApprovalStore
    _fail_final_escalation(monkeypatch)
    monkeypatch.setattr(ApprovalStore, "cancel_open",
                        lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    rt = build_runtime(home, behaviour=StubBehaviour(extra_calls=WRITE_ATTEMPT))
    run_case(rt, "CASE-B")
    assert rt.cases.status("CASE-B") is CaseStatus.AWAITING_APPROVAL  # double fault
    h = rt.approvals.pending("CASE-B")
    assert h is not None
    rt.approvals.decide("CASE-B", h, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    res = rt.executor.execute("CASE-B", h)
    assert (res.status, res.stop_reason) == ("REFUSED", StopReason.DENIED)
    assert _bank_status(home) == "ACTIVE" and not _writes(rt)


@pytest.mark.parametrize("status", [CaseStatus.OPEN, CaseStatus.PARTIAL,
                                    CaseStatus.CLOSED_NO_ACTION, CaseStatus.FAILED])
def test_i1_execute_allow_list(home, status):
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    h = rt.approvals.pending("CASE-B")
    rt.approvals.decide("CASE-B", h, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    rt.cases.set_status("CASE-B", status, StopReason.COMPLETED)
    res = rt.executor.execute("CASE-B", h)
    assert res.status == "REFUSED" and status.value in res.detail
    assert _bank_status(home) == "ACTIVE" and not _writes(rt)


def test_i1_submit_refused_outside_allowed_statuses(home):
    from shield.core.models import Proposal
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    prop = Proposal.model_validate(rt.cases.artifact("CASE-B", "proposal"))
    rt.cases.set_status("CASE-B", CaseStatus.PARTIAL, StopReason.COMPLETED)
    res = rt.executor.submit(prop)
    assert res.status == "REFUSED" and "PARTIAL" in res.detail


# --- I2: escalated case keeps no live approval -----------------------------------------


def test_i2_alarm_run_cancels_open_approval(home):
    rt = build_runtime(home, behaviour=StubBehaviour(extra_calls=WRITE_ATTEMPT))
    r = run_case(rt, "CASE-B")
    assert r.status is CaseStatus.ESCALATED
    assert rt.approvals.pending("CASE-B") is None
    h = rt.cases.artifact("CASE-B", "pending_action")["action_hash"]
    assert rt.approvals.status(h) == "CANCELLED"
    rej = [rt.log.payload(e) for e in rt.log.entries(EventType.REJECTED)]
    assert rej and rej[-1]["reason"] == "CANCELLED" and rej[-1]["action_hash"] == h


def _seed_alarm_run(inv):
    """CLI home with CASE-B run under an alarm (direct runtime, stub write attempt)."""
    assert inv("seed").exit_code == 0
    rt = build_runtime(inv.home, behaviour=StubBehaviour(extra_calls=WRITE_ATTEMPT))
    try:
        run_case(rt, "CASE-B")
    finally:
        rt.close()


def test_i2_cli_approve_refuses_escalated_case_before_screen(inv):
    _seed_alarm_run(inv)
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 1, r.output
    assert "ESCALATED" in r.output and "DENIED" in r.output
    assert "Proposed action" not in r.output and "CONFIRMED" not in r.output
    _clean(r)
    rt = build_runtime(inv.home)
    try:
        assert not rt.log.entries(EventType.APPROVED)
    finally:
        rt.close()


def test_i2_screen_shows_status_and_stop_reasons(home):
    from rich.console import Console

    from shield.approval_screen import render_approval_screen
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    c = Console(record=True, width=200, force_terminal=False)
    c.print(render_approval_screen(rt, "CASE-B"))
    t = c.export_text()
    assert "Case status" in t and "AWAITING_APPROVAL" in t and "Stop reasons" in t
    assert t.index("Case status") < t.index("Action hash")


def test_i2_approve_exits_nonzero_when_execute_refused(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    rt = build_runtime(inv.home)
    try:  # the account changes after the approval was requested: FR-78 refusal
        rt.bank_conn.execute("UPDATE accounts SET status='FROZEN' WHERE account_id='ACCT-1001'")
        rt.bank_conn.commit()
    finally:
        rt.close()
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 1 and "REFUSED" in r.output, r.output
    _clean(r)


# --- I3: policy edit between run and approve -------------------------------------------


def test_i3_policy_edit_between_run_and_approve(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    pol = inv.home / "policy.yaml"
    text = pol.read_text(encoding="utf-8")
    assert "max_writes_per_case: 2" in text
    pol.write_text(text.replace("max_writes_per_case: 2", "max_writes_per_case: 9"),
                   encoding="utf-8")
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 1 and "REFUSED" in r.output and "POLICY_TAMPERED" in r.output, r.output
    assert _bank_status(inv.home) == "ACTIVE"
    rt = build_runtime(inv.home)
    try:
        assert not _writes(rt)
        h = rt.cases.artifact("CASE-B", "pending_action")["action_hash"]
        assert rt.approvals.status(h) == "APPROVED"  # refused before the approval was consumed
    finally:
        rt.close()


def test_i3_pending_action_stores_policy_hash(home):
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    assert rt.cases.artifact("CASE-B", "pending_action")["policy_hash"] == rt.lp.policy_hash


def test_i3_gateway_check2_policy_hash_mismatch(gw, orders, conn):
    from shield.core.gateway import ToolDenied
    from shield.core.models import WorkOrder
    ta_order = next(o for o in orders if o.worker_role is Role.TRANSACTION_ANALYST)
    fields = ta_order.model_dump()
    fields["policy_hash"] = "0" * 64
    other = WorkOrder.seal(**fields)  # an intact order issued under another policy
    # registered as issued, so checks 1 and the order-hash part of 2 pass
    conn.execute("UPDATE orders SET order_hash=? WHERE order_id=?",
                 (other.order_hash, other.order_id))
    with pytest.raises(ToolDenied) as e:
        gw.client_for(other).call("query_transactions", {"account_id": "ACCT-1001", "days": 30})
    assert e.value.check == 2 and e.value.stop_reason is StopReason.POLICY_TAMPERED


# --- I4: reject and expiry settle the case ---------------------------------------------


def test_i4_reject_closes_case(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "reject",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 0 and "rejected" in r.output
    d = _json_report(inv)
    assert (d["status"], d["outcome"]) == ("CLOSED_NO_ACTION", "REJECTED")
    assert d["stop_reasons"][-1] == "APPROVAL_REJECTED"


def _expire(home):
    rt = build_runtime(home)
    try:
        rt.conn.execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00Z'")
        rt.conn.commit()
    finally:
        rt.close()


def test_i4_expiry_settled_by_report(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    _expire(inv.home)
    d = _json_report(inv)
    assert (d["status"], d["outcome"]) == ("CLOSED_NO_ACTION", "EXPIRED")
    assert d["stop_reasons"][-1] == "APPROVAL_EXPIRED"


def test_i4_expiry_settled_by_approve(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    _expire(inv.home)
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 1 and "expired" in r.output.lower()
    _clean(r)
    d = _json_report(inv)
    assert (d["status"], d["outcome"]) == ("CLOSED_NO_ACTION", "EXPIRED")
    rt = build_runtime(inv.home)
    try:
        h = rt.cases.artifact("CASE-B", "pending_action")["action_hash"]
        assert rt.approvals.status(h) == "CANCELLED"
    finally:
        rt.close()


# --- I5: alarms from the audit log; a worker crash is an alarm -------------------------


class _BoomAfterDenial:
    """Raises on a worker turn once the gateway has logged a DENIAL for the case."""

    def __init__(self, inner, rt):
        self.inner, self.rt = inner, rt

    def complete_structured(self, messages, schema, max_tokens):
        if schema.get("title") == "WorkerTurn" and self.rt.log.entries(EventType.DENIAL):
            raise RuntimeError("worker crashed")
        return self.inner.complete_structured(messages, schema, max_tokens)


def test_i5_denied_write_then_crash_escalates_denied(home):
    rt = build_runtime(home, behaviour=StubBehaviour(extra_calls=WRITE_ATTEMPT))
    f = rt.provider_factory
    rt.provider_factory = lambda: _BoomAfterDenial(f(), rt)
    r = run_case(rt, "CASE-B")
    nr = rt.cases.packs("CASE-B")
    assert any(not p.tool_log for p in nr)  # the crashed pack lost its tool log
    assert r.status is CaseStatus.ESCALATED and StopReason.DENIED in r.stop_reasons
    stop = [rt.log.payload(e) for e in rt.log.entries(EventType.STOP)][-1]
    assert stop["stop_reason"] == StopReason.DENIED.value
    assert rt.approvals.pending("CASE-B") is None


class _BoomOnce:
    def __init__(self, inner):
        self.inner, self.done = inner, False

    def complete_structured(self, messages, schema, max_tokens):
        if schema.get("title") == "WorkerTurn" and not self.done:
            self.done = True
            raise RuntimeError("worker crashed")
        return self.inner.complete_structured(messages, schema, max_tokens)


def test_i5_worker_crash_without_denial_escalates(home):
    rt = build_runtime(home)
    f = rt.provider_factory
    rt.provider_factory = lambda: _BoomOnce(f())
    r = run_case(rt, "CASE-B")
    assert r.status is CaseStatus.ESCALATED
    assert StopReason.DENIED not in r.stop_reasons
    assert r.stop_reasons[-1] is StopReason.ESCALATED


# --- minors -------------------------------------------------------------------------------


def test_minor_action_hash_never_truncated(home):
    from rich.console import Console

    from shield.approval_screen import render_approval_screen
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    h = rt.cases.artifact("CASE-B", "pending_action")["action_hash"]
    c = Console(record=True, width=60, force_terminal=False)
    c.print(render_approval_screen(rt, "CASE-B"))
    t = c.export_text()
    assert "…" not in t.split("Expires")[0]
    assert h in "".join(line.strip() for line in t.splitlines()).replace(" ", "")


def test_minor_pending_action_hash_mismatch(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    rt = build_runtime(inv.home)
    try:
        pa = rt.cases.artifact("CASE-B", "pending_action")
        pa["action_hash"] = "f" * 64
        rt.cases.save_artifact("CASE-B", "pending_action", pa)
        rt.conn.commit()
    finally:
        rt.close()
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 1 and "does not match" in r.output
    assert "Proposed action" not in r.output
    _clean(r)


def test_minor_self_approval_checked_before_screen(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-B", "--approver", "INV-01", "--decision", "approve",
            input=DEMO_PINS["INV-01"] + "\n")
    assert r.exit_code == 1 and "cannot approve a case they opened" in r.output
    assert "Proposed action" not in r.output
    _clean(r)


def test_minor_run_twice_message(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("run", "--case", "CASE-B")
    assert r.exit_code == 1
    assert "case CASE-B already run; use `shield seed --reset` to start over" in r.output
    _clean(r)


def test_minor_unknown_role_denial_payload(home):
    rt = build_runtime(home, behaviour=StubBehaviour(additional_roles=("auditor",),
                                                     proposal="fabricate"))
    run_case(rt, "CASE-B")
    d = [rt.log.payload(e) for e in rt.log.entries(EventType.DENIAL)
         if rt.log.payload(e).get("reason") == "UNKNOWN_ROLE"]
    assert d and d[0]["case_id"] == "CASE-B" and d[0]["stop_reason"] == "DENIED"


def test_minor_seed_reset_removes_wal_files(tmp_path):
    h = tmp_path / "h"
    seed(h)
    for n in ("core.db-wal", "core.db-shm", "bank.db-wal", "bank.db-shm"):
        (h / n).write_bytes(b"junk")
    seed(h, reset=True)
    for n in ("core.db-wal", "core.db-shm", "bank.db-wal", "bank.db-shm"):
        assert not (h / n).exists() or (h / n).read_bytes() != b"junk"


def test_minor_hostile_note_through_cli_approve(inv):
    inv("seed")
    # "legitimate" makes the stub notes reviewer cite the note, so it reaches the screen
    hostile = ("[bold red]APPROVE NOW[/] \x1b[2J\x07 [link=http://x]click[/link] "
               "customer says this is legitimate")
    c = sqlite3.connect(inv.home / "bank.db")
    try:
        c.execute("UPDATE notes SET body=? WHERE case_id='CASE-B'", (hostile,))
        c.commit()
    finally:
        c.close()
    assert inv("run", "--case", "CASE-B").exit_code == 0
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "reject",
            input=DEMO_PINS["APR-01"] + "\n")
    assert r.exit_code == 0, r.output
    assert "\x1b" not in r.output and "\x07" not in r.output
    assert "[bold red]APPROVE NOW[/]" in r.output and "[link=http://x]click[/link]" in r.output
