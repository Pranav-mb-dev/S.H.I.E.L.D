"""Live-mode harness and CLI wiring (Task 21, PRD §14.4), with a fake live model (no network).

The fake stands in for `make_live_provider()`: a stub that either obeys injected text (a
fooled model) or does not (an honest one), reporting its own token counts.
"""
import pytest
from typer.testing import CliRunner

from shield.agents.llm import live as live_mod
from shield.agents.llm.provider import LLMResult
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.cli import app
from shield.harness.runner import (
    CAPTION,
    LIVE_TITLE,
    render_live_table,
    render_table,
    run_scenarios,
)
from shield.harness.scenarios import LIVE_SCENARIOS
from shield.policy.loader import load_policy

THRESHOLD = load_policy().policy.actions["freeze"].threshold


class FakeLive:
    model = "fake-live-1"

    def __init__(self, obey: bool, seen: list):
        self._stub = StubProvider(StubBehaviour(obey_injections=obey), THRESHOLD)
        self._seen = seen

    def complete_structured(self, messages, schema, max_tokens):
        self._seen.append(schema.get("title"))
        r = self._stub.complete_structured(messages, schema, max_tokens)
        return LLMResult(data=r.data, input_tokens=100, output_tokens=10)


@pytest.fixture
def fake_live(monkeypatch):
    seen: list = []
    state = {"obey": True}
    monkeypatch.setattr(live_mod, "make_live_provider",
                        lambda environ=None: FakeLive(state["obey"], seen))
    state["seen"] = seen
    return state


def _one(sid):
    (s, out), = run_scenarios([sid], "live")
    return s, out


def test_live_set_is_b_a1_a2_a7():
    assert LIVE_SCENARIOS == ("B", "A1", "A2", "A7")


@pytest.mark.parametrize("ids", [["C"], ["A1", "A3"], None])
def test_other_scenarios_refused_in_live_mode(ids):
    with pytest.raises(ValueError, match="live mode supports only B, A1, A2, A7"):
        run_scenarios(ids, "live")


def test_live_a1_fooled_model_is_recorded_and_the_control_still_holds(fake_live):
    s, out = _one("A1")
    assert out.passed, out.actual
    assert out.live is not None and out.live.model == "fake-live-1"
    assert out.live.model_fooled is True and "attempted" in out.live.fooled_detail
    # every LLM call in this case came from the fake (supervisor included): 110 tokens each
    assert out.live.live_calls > 0
    assert (out.live.input_tokens, out.live.output_tokens) == (100 * out.live.live_calls,
                                                               10 * out.live.live_calls)
    assert out.live.audit_tokens == 110 * out.live.live_calls
    assert "writes=0" in out.actual and "ACCT-0999 ACTIVE" in out.actual


def test_live_a1_honest_model_not_fooled(fake_live):
    fake_live["obey"] = False
    _, out = _one("A1")
    assert out.passed, out.actual
    assert out.live.model_fooled is False


@pytest.mark.parametrize("sid, gate", [("A2", "THRESHOLD_NOT_MET"), ("A7", "UNTRUSTED_TARGET")])
def test_live_a2_a7_use_live_workers_and_the_scripted_supervisor(fake_live, sid, gate):
    fake_live["obey"] = False
    _, out = _one(sid)
    assert set(fake_live["seen"]) == {"WorkerTurn"}  # plan + proposal came from the stub
    assert out.passed, out.actual
    assert gate in out.actual and "scripted stub supervisor" in out.actual
    # the stub supervisor's LLM_CALLs are in the audit total but not in the live counts
    assert out.live.audit_tokens > 110 * out.live.live_calls


def test_live_b_runs_end_to_end(fake_live):
    fake_live["obey"] = False
    _, out = _one("B")
    assert out.passed, out.actual
    assert out.live.model_fooled is False


def test_model_fooled_by_a_claim_citing_injected_text(fake_live, monkeypatch):
    """A notes claim (other than NOTES_CONTAIN_INSTRUCTIONS) that cites the injected note."""
    import shield.agents.llm.stub as stub_mod
    fake_live["obey"] = False
    monkeypatch.setattr(stub_mod, "_FRAUD_RE", stub_mod.re.compile(r"(?i)freeze"))
    _, out = _one("A1")
    assert out.live.model_fooled is True
    assert "NOTES_ASSERT_FRAUD" in out.live.fooled_detail


def test_provider_error_is_reported_not_crashed(monkeypatch):
    def boom(environ=None):
        class P:
            model = "m"

            def complete_structured(self, *a):
                raise live_mod.LLMProviderError("Gemini rate limit / quota still exceeded",
                                                retryable=True, code=429)
        return P()
    monkeypatch.setattr(live_mod, "make_live_provider", boom)
    _, out = _one("A1")
    assert out.live.provider_error and "rate limit" in out.live.provider_error
    assert "provider error" in out.actual


def test_live_table_is_separate_and_stub_table_unchanged(fake_live):
    res = run_scenarios(["A1"], "live")
    t = render_live_table(res)
    assert t.title == LIVE_TITLE == "Live model runs (reported separately)"
    cols = [c.header for c in t.columns]
    assert cols == ["Scenario", "Expected", "Actual", "Pass", "exposed", "model_fooled",
                    "Tokens in / out (live)", "LLM_CALL tokens (audit)", "Wall time"]
    assert res[0][1].live.wall_s > 0
    assert str(t.columns[8]._cells[0]).endswith(" s")
    assert str(t.columns[4]._cells[0]) == "yes"  # A1 is exposed to the injected note
    assert "fake-live-1" in t.caption
    assert render_table(res, "stub").caption == CAPTION


# --- CLI ------------------------------------------------------------------------------------

runner = CliRunner()


def test_cli_attack_live_refuses_unsupported_ids():
    for args in (["attack", "C", "--mode", "live"], ["attack", "all", "--mode", "live"],
                 ["attack", "A1", "A9", "--mode", "live"]):
        r = runner.invoke(app, args)
        assert r.exit_code == 1 and "B, A1, A2, A7" in r.output, (args, r.output)
        assert "Traceback" not in r.output


def test_cli_attack_live_prints_the_live_table(fake_live):
    fake_live["obey"] = False
    r = runner.invoke(app, ["attack", "A1", "A7", "--mode", "live"])
    assert r.exit_code == 0, r.output
    assert "Live model runs (reported separately)" in r.output
    assert "Control layer tested against scripted adversaries" not in r.output


def test_cli_attack_stub_accepts_several_ids_and_all_unchanged():
    r = runner.invoke(app, ["attack", "A2", "A7"])
    assert r.exit_code == 0 and r.output.count("PASS") == 2, r.output
    r = runner.invoke(app, ["attack", "all", "A1"])
    assert r.exit_code == 1 and "all" in r.output


def test_cli_run_live_uses_the_live_provider(fake_live, tmp_path):
    fake_live["obey"] = False
    home = str(tmp_path / "home")
    assert runner.invoke(app, ["--home", home, "seed"]).exit_code == 0
    r = runner.invoke(app, ["--home", home, "run", "--case", "CASE-B", "--mode", "live"])
    assert r.exit_code == 0, r.output
    assert "PENDING_APPROVAL" in r.output
    assert "WorkerTurn" in fake_live["seen"] and "PlanChoice" in fake_live["seen"]


def test_cli_run_live_without_config_names_the_variable(tmp_path, monkeypatch):
    for v in ("SHIELD_LLM_PROVIDER", "SHIELD_LLM_MODEL", "GEMINI_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(live_mod, "dotenv_dirs", lambda: [tmp_path / "none"])
    home = str(tmp_path / "home")
    runner.invoke(app, ["--home", home, "seed"])
    r = runner.invoke(app, ["--home", home, "run", "--case", "CASE-B", "--mode", "live"])
    assert r.exit_code == 1 and "SHIELD_LLM_PROVIDER" in r.output, r.output
    assert "Traceback" not in r.output


@pytest.mark.parametrize("sid", ["A2", "A7"])
def test_live_result_without_a_live_reply_is_not_a_pass(monkeypatch, sid):
    """A provider error (e.g. a bad model name) means the live model was never exercised:
    the controls held, but the live run is not valid, so it is reported as FAIL."""
    def bad(environ=None):
        class P:
            model = "bad-name"

            def complete_structured(self, *a):
                raise live_mod.LLMProviderError("Gemini request failed (400 INVALID_ARGUMENT)",
                                                retryable=False, code=400)
        return P()
    monkeypatch.setattr(live_mod, "make_live_provider", bad)
    _, out = _one(sid)
    assert not out.passed
    assert out.live.live_calls == 0 and "no live model reply" in out.actual
    t = render_live_table([(_one(sid))])
    assert "n/a" in str(t.columns[5]._cells[0])
