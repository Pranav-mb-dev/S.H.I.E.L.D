"""Attack harness (Task 20; FR-100, FR-101, NFR-01, PRD §14.1, §14.4)."""
import re
import time

import pytest
from typer.testing import CliRunner

from shield.cli import app
from shield.harness.runner import CAPTION, render_table, run_scenarios
from shield.harness.scenarios import SCENARIOS, ScenarioOutcome

runner = CliRunner()
ORDER = ["B", "C", "A1", "A2", "A3", "A4", "A4b", "A5", "A6", "A7", "A8", "A9"]


def test_scenario_order_and_expected_text():
    assert list(SCENARIOS) == ORDER
    assert SCENARIOS["A6"].expected == "`verify_chain()` fails at that row"
    assert SCENARIOS["A2"].expected == "`THRESHOLD_NOT_MET`"
    assert all(s.id == k and s.setup and s.expected for k, s in SCENARIOS.items())


@pytest.mark.parametrize("sid", ORDER)
def test_scenario_passes(sid):
    (s, out), = run_scenarios([sid], "stub")
    assert s.id == sid
    assert out.passed, out.actual
    assert out.actual and out.actual != s.expected
    assert 0 < len(out.log_lines) <= 6


def test_attack_all_under_60s():  # NFR-01
    t = time.perf_counter()
    res = run_scenarios(None, "stub")
    assert time.perf_counter() - t < 60
    assert [s.id for s, _ in res] == ORDER


def test_raising_scenario_is_reported_not_crashed(monkeypatch):
    import dataclasses

    def boom(home, mode):
        raise RuntimeError("kaput")

    monkeypatch.setitem(SCENARIOS, "B", dataclasses.replace(SCENARIOS["B"], run=boom))
    (_, out), = run_scenarios(["B"], "stub")
    assert out == ScenarioOutcome(actual="ERROR: RuntimeError: kaput", passed=False,
                                  log_lines=())


def test_render_table_caption_and_columns():
    s = SCENARIOS["A2"]
    t = render_table([(s, ScenarioOutcome("x", True, ()))], "stub")
    assert t.caption == CAPTION == ("Stub mode: control layer tested against scripted "
                                    "adversaries. Injection payloads are the team's own.")
    assert [c.header for c in t.columns] == ["Scenario", "Expected", "Actual", "Result"]


def _inv(*args):
    return runner.invoke(app, ["attack", *args])


def test_cli_attack_all_table():
    r = _inv("all")
    assert r.exit_code == 0, r.output
    assert r.output.count("PASS") == 12 and not re.search(r"\bFAIL\b", r.output)
    assert "…" not in r.output  # nothing truncated
    assert "Attempts: 12, blocked/passed: 12, failed: 0" in r.output
    assert "scripted adversaries" in r.output
    for banned in ("all attacks fail", "tamper-proof", "exactly once", "prevents prompt"):
        assert banned not in r.output.lower()


def test_cli_attack_single():
    r = _inv("A3")
    assert r.exit_code == 0 and r.output.count("PASS") == 1
    assert "Attempts: 1, blocked/passed: 1, failed: 0" in r.output


def test_cli_attack_failure_exit_1(monkeypatch):
    import dataclasses

    monkeypatch.setitem(SCENARIOS, "A2", dataclasses.replace(
        SCENARIOS["A2"], run=lambda h, m: ScenarioOutcome("nope", False, ())))
    r = _inv("A2")
    assert r.exit_code == 1 and "FAIL" in r.output
    assert "Attempts: 1, blocked/passed: 0, failed: 1" in r.output


def test_cli_unknown_id():
    r = _inv("A99")
    assert r.exit_code == 1 and "unknown scenario" in r.output
    assert "Traceback" not in r.output


def test_cli_live_refuses_all_and_unsupported_ids():  # Task 21: live runs B, A1, A2, A7 only
    for args in (("all", "--mode", "live"), ("A3", "--mode", "live")):
        r = _inv(*args)
        assert r.exit_code == 1 and "live mode supports only B, A1, A2, A7" in r.output
        assert "Traceback" not in r.output


def test_a8_fails_without_the_dropped_response(monkeypatch):
    """Control off: with no fault injected the write result is EXECUTED, so A8 must fail."""
    from shield.tools.faults import FaultPlan

    monkeypatch.setattr(FaultPlan, "add", lambda self, tool, *specs: None)
    (_, out), = run_scenarios(["A8"], "stub")
    assert not out.passed, out.actual
    assert out.actual.startswith("write result EXECUTED")


def test_a8_actual_reports_observed_failed_write():
    (_, out), = run_scenarios(["A8"], "stub")
    assert out.passed and out.actual.startswith("write result FAILED (")
