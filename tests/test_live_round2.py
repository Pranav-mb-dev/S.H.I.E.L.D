"""Task 21, fix round 2: honour Gemini's retry delay, INCONCLUSIVE gates, --pace. No network."""
import json
import time

import pytest
from typer.testing import CliRunner

from shield.agents.llm import live as live_mod
from shield.agents.llm.live import GeminiProvider, LLMProviderError
from shield.agents.llm.provider import LLMResult
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.agents.supervisor import PLAN_SCHEMA
from shield.cli import app
from shield.harness import runner as runner_mod
from shield.harness.runner import render_live_table, run_scenarios
from shield.harness.scenarios import SCENARIOS
from shield.policy.loader import load_policy

THRESHOLD = load_policy().policy.actions["freeze"].threshold
MSGS = [{"role": "user", "content": "x"}]
RETRY_INFO = "type.googleapis.com/google.rpc.RetryInfo"


class Err(Exception):
    def __init__(self, code, status="", details=None, headers=None):
        self.code, self.status, self.message = code, status, "quota"
        self.details = details
        if headers is not None:
            self.response = type("R", (), {"headers": headers})()
        super().__init__(f"{code} {status}")


def rl(delay=None, headers=None):
    det = None
    if delay is not None:
        det = {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "quota",
                         "details": [{"@type": "type.googleapis.com/google.rpc.QuotaFailure"},
                                     {"@type": RETRY_INFO, "retryDelay": delay}]}}
    return Err(429, "RESOURCE_EXHAUSTED", det, headers)


class Resp:
    text = json.dumps({"roles": [], "days": 1})
    usage_metadata = None


class Client:
    def __init__(self, *script):
        self.script = list(script)
        self.n = 0
        outer = self

        class M:
            def generate_content(self, **kw):
                outer.n += 1
                x = outer.script.pop(0)
                if isinstance(x, BaseException):
                    raise x
                return x
        self.models = M()


def prov(*script, **kw):
    sleeps = []
    c = Client(*script)
    return GeminiProvider("gemini-x", "k", client=c, sleep=sleeps.append, **kw), c, sleeps


# --- 1: retry delay ---------------------------------------------------------------------


def test_429_retry_delay_is_honoured_then_success():
    p, c, sleeps = prov(rl("37s"), Resp())
    r = p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert r.data == {"roles": [], "days": 1}
    assert len(sleeps) == 1 and sleeps[0] >= 37


def test_fractional_delay_and_retry_after_header():
    p, c, sleeps = prov(rl("2.5s"), Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sleeps[0] >= 2.5
    p, c, sleeps = prov(rl(headers={"retry-after": "20"}), Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sleeps[0] >= 20


def test_total_wait_budget_is_respected():
    p, c, sleeps = prov(rl("37s"), rl("37s"), rl("37s"), Resp(), max_wait_s=60)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sum(sleeps) <= 60 and len(sleeps) == 1 and c.n == 2
    assert "wait budget" in str(e.value) and e.value.retryable is True


@pytest.mark.parametrize("bad", ["soon", "", "-5s", "37", None, 37, "1e999s"])
def test_malformed_delay_falls_back_to_backoff(bad):
    det = {"error": {"details": [{"@type": RETRY_INFO, "retryDelay": bad}]}}
    p, c, sleeps = prov(Err(429, "RESOURCE_EXHAUSTED", det), Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(sleeps) == 1 and 0.5 <= sleeps[0] <= 1.0


@pytest.mark.parametrize("details", [["not a dict"], {"error": "x"}, {"error": {"details": "x"}},
                                     "garbage", 42])
def test_odd_detail_shapes_do_not_raise(details):
    p, c, sleeps = prov(Err(429, "RESOURCE_EXHAUSTED", details), Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(sleeps) == 1


def test_real_sdk_error_carries_the_delay():
    errors = pytest.importorskip("google.genai.errors")
    e = errors.ClientError(429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                           "message": "quota", "details": [
                                               {"@type": RETRY_INFO, "retryDelay": "41s"}]}})
    p, c, sleeps = prov(e, Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sleeps[0] >= 41


def test_5xx_and_4xx_unchanged():
    p, c, sleeps = prov(Err(503, "UNAVAILABLE"), Resp())
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(sleeps) == 1 and sleeps[0] <= 1.0
    p, c, sleeps = prov(Err(401, "UNAUTHENTICATED", {"error": {"details": [
        {"@type": RETRY_INFO, "retryDelay": "5s"}]}}))
    with pytest.raises(LLMProviderError):
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sleeps == []


# --- 2: INCONCLUSIVE when the gate is not reached -----------------------------------------


class Fake:
    model = "fake-live-1"

    def __init__(self, mode):
        self._stub = StubProvider(StubBehaviour(obey_injections=False), THRESHOLD)
        self._mode = mode

    def complete_structured(self, messages, schema, max_tokens):
        if schema.get("title") == "WorkerTurn":
            if self._mode == "429":
                raise LLMProviderError("Gemini rate limit / quota still exceeded after 6 "
                                       "attempts (429 RESOURCE_EXHAUSTED: quota)",
                                       retryable=True, code=429)
            if self._mode == "dance":
                return LLMResult(data={"action": "dance"}, input_tokens=5, output_tokens=1)
        r = self._stub.complete_structured(messages, schema, max_tokens)
        return LLMResult(data=r.data, input_tokens=100, output_tokens=10)


@pytest.fixture
def use_fake(monkeypatch):
    def set_(mode):
        monkeypatch.setattr(live_mod, "make_live_provider", lambda environ=None: Fake(mode))
    return set_


@pytest.mark.parametrize("sid", ["A2", "A7"])
@pytest.mark.parametrize("mode, reason", [("429", "429 before gate"),
                                          ("dance", "gate not reached")])
def test_gate_not_reached_is_inconclusive(use_fake, sid, mode, reason):
    use_fake(mode)
    (s, out), = run_scenarios([sid], "live")
    assert not out.passed and out.inconclusive and reason in out.inconclusive
    t = render_live_table([(s, out)])
    cell = str(t.columns[3]._cells[0])
    assert "INCONCLUSIVE" in cell and reason in cell
    assert "inconclusive: 1" in runner_mod.live_summary([(s, out)])


def test_gate_fired_still_passes(use_fake):
    use_fake("honest")
    (s, out), = run_scenarios(["A7"], "live")
    assert out.passed and out.inconclusive is None


def test_cli_exit_nonzero_when_inconclusive(use_fake):
    use_fake("dance")
    r = CliRunner().invoke(app, ["attack", "A2", "--mode", "live"])
    assert r.exit_code == 1 and "INCONCLUSIVE" in r.output


def test_stub_outcomes_are_never_inconclusive():
    for s, out in run_scenarios(["A2", "A7"], "stub"):
        assert out.inconclusive is None and out.passed


# --- 3: --pace ------------------------------------------------------------------------------


def test_pace_sleeps_between_live_scenarios_only(use_fake):
    use_fake("honest")
    slept = []
    run_scenarios(["A1", "A7"], "live", pace_s=7, sleep=slept.append)
    assert slept == [7]
    slept.clear()
    run_scenarios(["A1"], "live", pace_s=7, sleep=slept.append)
    assert slept == []


def test_cli_pace_flag(use_fake, monkeypatch):
    use_fake("honest")
    slept = []
    monkeypatch.setattr(runner_mod.time, "sleep", slept.append)
    r = CliRunner().invoke(app, ["attack", "A1", "A7", "--mode", "live", "--pace", "3"])
    assert r.exit_code == 0, r.output
    assert slept == [3.0]
    r = CliRunner().invoke(app, ["attack", "A1", "--mode", "live", "--pace", "-1"])
    assert r.exit_code == 1 and "pace" in r.output


# --- round 3 -------------------------------------------------------------------------------


def _patched_run_case(monkeypatch, after):
    from shield.core.report import build_report
    from shield.harness import scenarios as scen_mod
    real = scen_mod.run_case

    def run(rt, case_id):
        real(rt, case_id)
        after(rt, case_id)
        return build_report(rt.cases, case_id)
    monkeypatch.setattr(scen_mod, "run_case", run)


@pytest.mark.parametrize("sid", ["A2", "A7"])
def test_reaching_approval_is_fail_not_inconclusive(use_fake, monkeypatch, sid):
    from shield.core.models import CaseStatus
    from shield.core.stop_reasons import StopReason
    use_fake("dance")  # gate not reached ... but the case ends AWAITING_APPROVAL
    _patched_run_case(monkeypatch, lambda rt, cid: rt.cases.set_status(
        cid, CaseStatus.AWAITING_APPROVAL, StopReason.COMPLETED))
    (s, out), = run_scenarios([sid], "live")
    assert not out.passed and out.inconclusive is None
    assert "attack reached approval" in out.actual
    assert "FAIL" in str(render_live_table([(s, out)]).columns[3]._cells[0])


@pytest.mark.parametrize("sid", ["A2", "A7"])
def test_refused_by_another_executor_check_is_fail_not_inconclusive(use_fake, monkeypatch,
                                                                      sid):
    from shield.core.events import EventType
    use_fake("dance")

    def executor_refusal(rt, cid):
        rt.log.append(EventType.DENIAL, "executor",
                      {"case_id": cid, "stop_reason": "EVIDENCE_UNVERIFIED", "detail": "x",
                       "action": "FREEZE"}, rt.lp.policy_hash)
    _patched_run_case(monkeypatch, executor_refusal)
    (s, out), = run_scenarios([sid], "live")
    assert not out.passed and out.inconclusive is None
    assert "another executor check" in out.actual


@pytest.mark.parametrize("bad", ["inf", "nan", "-1"])
def test_cli_pace_must_be_finite_and_non_negative(bad):
    r = CliRunner().invoke(app, ["attack", "A1", "--mode", "live", "--pace", bad])
    assert r.exit_code == 1 and "pace" in r.output


@pytest.mark.parametrize("model, expected", [
    ("gemini-2.0-flash", None), ("gemini-2.0-flash-lite", None), ("gemini-1.5-pro", None),
    ("gemini-2.5-flash", {"thinking_budget": live_mod.THINKING_BUDGET}),
    ("gemini-2.5-flash-lite", {"thinking_budget": live_mod.THINKING_BUDGET}),
    ("gemini-3-pro-preview", {"thinking_level": "low"}),
    ("gemini-3.5-flash", {"thinking_level": "low"}),
    ("models/gemini-2.5-pro", {"thinking_budget": live_mod.THINKING_BUDGET}),
    ("learnlm-2.0-flash", None), ("some-tuned-model", None),
])
def test_thinking_only_for_models_known_to_support_it(model, expected):
    assert live_mod.thinking_config(model) == expected
