"""CLI (Task 19, FR-80, FR-81, section 15.3, Review Focus 2 and 5)."""
import json

import pytest
from typer.testing import CliRunner

from shield.cli import app
from shield.harness.demo_pins import DEMO_PINS

runner = CliRunner()
PIN = DEMO_PINS["APR-01"] + "\n"


@pytest.fixture
def inv(tmp_path):
    home = tmp_path / "home"

    def _inv(*args, **kw):
        return runner.invoke(app, ["--home", str(home), *args], **kw)
    _inv.home = home
    return _inv


def _clean(r):
    assert r.exception is None or isinstance(r.exception, SystemExit), r.exception
    assert "Traceback" not in r.output


def test_seed_run_approve_verify(inv):
    assert inv("seed").exit_code == 0
    r = inv("run", "--case", "CASE-B", "--mode", "stub")
    assert r.exit_code == 0, r.output
    assert "PENDING_APPROVAL" in r.output
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=PIN)
    assert r.exit_code == 0 and "CONFIRMED" in r.output, r.output
    for h in ("Proposed action", "AI-written summary (not verified)"):
        assert h in r.output
    v = inv("verify-log")
    assert v.exit_code == 0 and v.output.startswith("OK (")


def test_reject(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "reject",
            input=PIN)
    assert r.exit_code == 0 and "rejected" in r.output


def test_prompt_when_no_decision(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", input=PIN + "n\n")
    assert r.exit_code == 0 and "rejected" in r.output


def test_self_approval_rejected(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-B", "--approver", "INV-01", "--decision", "approve",
            input=DEMO_PINS["INV-01"] + "\n")
    assert r.exit_code == 1 and "cannot approve a case they opened" in r.output
    _clean(r)


def test_approve_nothing_pending(inv):
    inv("seed"); inv("run", "--case", "CASE-C")  # conflict: escalated, nothing to approve
    r = inv("approve", "--case", "CASE-C", "--approver", "APR-01", "--decision", "approve")
    # I2: refused before the screen, naming the status and stop reasons
    assert r.exit_code == 1 and "nothing to approve" in r.output
    assert "ESCALATED" in r.output and "UNRESOLVED_CONFLICT" in r.output
    assert "Proposed action" not in r.output
    _clean(r)


def test_approve_unknown_case(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("approve", "--case", "CASE-NOPE", "--approver", "APR-01", "--decision", "approve")
    assert r.exit_code == 1 and "unknown case" in r.output
    _clean(r)


def test_run_unknown_case_and_twice(inv):
    inv("seed")
    r = inv("run", "--case", "CASE-NOPE")
    assert r.exit_code == 1; _clean(r)
    inv("run", "--case", "CASE-B")
    r = inv("run", "--case", "CASE-B")
    assert r.exit_code == 1; _clean(r)


def test_run_before_seed(inv):
    r = inv("run", "--case", "CASE-B")
    assert r.exit_code == 1 and "not seeded" in r.output
    _clean(r)


def test_policy_deleted(inv):
    inv("seed")
    (inv.home / "policy.yaml").unlink()
    r = inv("run", "--case", "CASE-B")
    assert r.exit_code == 1 and "policy.yaml" in r.output
    _clean(r)


def test_live_fails_cleanly(inv):
    inv("seed")
    r = inv("run", "--case", "CASE-B", "--mode", "live")
    assert r.exit_code == 1; _clean(r)


def test_expired_approval(inv, tmp_path):
    from datetime import timedelta
    from shield.core.clock import FixedClock
    from shield.data.seed import SEED_NOW
    from shield.runtime import build_runtime
    inv("seed"); inv("run", "--case", "CASE-B")
    # expire by rewriting the stored expiry into the past
    rt = build_runtime(inv.home)
    rt.conn.execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00Z'")
    rt.conn.commit()
    rt.close()
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve")
    assert r.exit_code == 1 and "expired" in r.output.lower()  # I4: settled, not just refused
    _clean(r)


def test_verify_log_broken(inv):
    from shield.runtime import build_runtime
    inv("seed"); inv("run", "--case", "CASE-B")
    rt = build_runtime(inv.home)
    rt.conn.execute("DROP TRIGGER log_no_update")
    rt.conn.execute("UPDATE log SET actor='x' WHERE idx=1")
    rt.conn.commit()
    rt.close()
    r = inv("verify-log")
    assert r.exit_code == 1 and r.output.strip() == "BROKEN at 1"


def test_report_table_and_json(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    r = inv("report", "--case", "CASE-B")
    assert r.exit_code == 0 and "CASE-B" in r.output
    j = inv("report", "--case", "CASE-B", "--json")
    d = json.loads(j.output)
    assert d["case_id"] == "CASE-B" and d["outcome"] == "PENDING_APPROVAL"
    assert inv("report", "--case", "CASE-NOPE").exit_code == 1



def test_report_shows_profile_gap_detail(inv):  # fix 1 round 1 addendum
    from shield.agents.llm.stub import StubBehaviour
    from shield.run import run_case
    from shield.runtime import build_runtime

    inv("seed")
    rt = build_runtime(inv.home, behaviour=StubBehaviour(skip_profiles=2))
    try:
        run_case(rt, "CASE-B")
    finally:
        rt.close()
    detail = "required profiles not fetched: ACCT-2002, ACCT-2003"
    j = json.loads(inv("report", "--case", "CASE-B", "--json").output)
    w = next(w for w in j["workers"] if w["role"] == "counterparty_analyst")
    assert (w["stop_reason"], w["stop_detail"]) == ("EVIDENCE_UNVERIFIED", detail)
    t = inv("report", "--case", "CASE-B")
    assert t.exit_code == 0, t.output
    assert f"counterparty_analyst: EVIDENCE_UNVERIFIED ({detail})" in t.output, t.output


def test_attack_wired(inv):  # Task 20 replaced the placeholder; full runs in test_scenarios
    r = inv("attack", "A2")
    assert r.exit_code == 0 and "PASS" in r.output, r.output
    assert "not built yet" not in r.output


def test_no_forbidden_wording():
    import pathlib
    src = (pathlib.Path(__file__).parents[1] / "shield" / "cli.py").read_text().lower()
    for w in ("exactly once", "tamper-proof", "prevents prompt injection"):
        assert w not in src
