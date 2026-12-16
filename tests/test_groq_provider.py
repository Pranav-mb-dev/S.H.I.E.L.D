"""Groq provider: HTTP is mocked at the transport, so no test touches the network."""
import json
import logging

import httpx2
import pytest
from typer.testing import CliRunner

from shield.agents.llm import live as live_mod
from shield.agents.llm import make_provider
from shield.agents.llm.groq import (
    BASE_URL,
    DEFAULT_MODEL,
    GroqProvider,
    make_groq_provider,
    strict_schema,
)
from shield.agents.llm.live import (
    GeminiProvider,
    LLMProviderError,
    choose_provider,
    to_gemini_schema,
)
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.agents.supervisor import PLAN_SCHEMA, proposal_schema
from shield.agents.worker import WORKER_TURN_SCHEMA, _parse_turn
from shield.cli import app
from shield.core.events import EventType
from shield.core.models import CaseStatus
from shield.core.stop_reasons import StopReason
from shield.data.seed import seed
from shield.policy.loader import load_policy
from shield.run import run_case
from shield.runtime import build_runtime

KEY = "gsk_SECRET-test-key-0123456789"
THRESHOLD = load_policy().policy.actions["freeze"].threshold
MSGS = [{"role": "system", "content": "You are X."}, {"role": "user", "content": "go"}]
CALL = {"action": "call_tool", "tool": "query_transactions",
        "args": {"account_id": "ACCT-1001", "days": 30}}
BAD_REPLIES = ["not json", "", "[1, 2]", '{"action": "call_tool"', "```json\n{}\n```"]


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    seed(h)
    return h


def ok(content, prompt=11, completion=7, **usage):
    return httpx2.Response(200, json={
        "choices": [{"message": {"role": "assistant", "content": content},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion, **usage}})


def err(status, message="m", headers=None, **fields):
    return httpx2.Response(status, headers=headers, json={"error": {"message": message, **fields}})


def prov(*script, model="test-model", **kw):
    """A provider answering from `script` (responses, or exceptions to raise)."""
    script, seen, sleeps = list(script), [], []

    def handler(request):
        seen.append(request)
        item = script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    return GroqProvider(model, KEY, client=client, sleep=sleeps.append, **kw), seen, sleeps


# --- request and valid replies ------------------------------------------------------------


def test_request_shape_in_json_mode():
    p, seen, _ = prov(ok(json.dumps(CALL)))
    p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert str(seen[0].url) == f"{BASE_URL}/chat/completions"
    body = json.loads(seen[0].content)
    assert body["model"] == "test-model" and body["temperature"] == 0
    assert body["response_format"] == {"type": "json_object"}
    assert body["max_completion_tokens"] == 2048
    assert "reasoning_effort" not in body
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    system = body["messages"][0]["content"]
    assert system.startswith("You are X.") and "JSON" in system  # JSON mode needs the word
    assert json.loads(system.split("JSON Schema:\n")[1]) == WORKER_TURN_SCHEMA


def objects(s):
    """Every object schema inside `s`."""
    if isinstance(s, dict):
        if "properties" in s:
            yield s
        for v in s.values():
            yield from objects(v)


@pytest.mark.parametrize("schema", [WORKER_TURN_SCHEMA, PLAN_SCHEMA, proposal_schema(["T0"])],
                         ids=lambda s: s["title"])
def test_default_model_uses_a_strict_schema(schema):
    p, seen, _ = prov(ok("{}"), model=DEFAULT_MODEL)
    p.complete_structured(MSGS, schema, 100)
    body = json.loads(seen[0].content)
    assert body["reasoning_effort"] == "low"
    fmt = body["response_format"]
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["strict"] is True
    assert fmt["json_schema"]["name"] == schema["title"]
    sent = fmt["json_schema"]["schema"]
    assert sent == strict_schema(to_gemini_schema(schema)[0])
    for o in objects(sent):
        assert o["additionalProperties"] is False and o["required"] == list(o["properties"])
    assert "JSON Schema" not in body["messages"][0]["content"]  # not sent twice


@pytest.mark.parametrize("wire,turn", [
    ({**CALL, "args": json.dumps(CALL["args"]), "pack": None}, ("call", CALL["tool"], CALL["args"])),
    ({"action": "finish", "tool": None, "args": None, "pack": {"claims": []}},
     ("finish", {"claims": []}, None)),
    ({"action": "call_tool", "tool": None, "args": None, "pack": None}, None)])
def test_strict_reply_is_mapped_back_to_a_worker_turn(wire, turn):
    p, _, _ = prov(ok(json.dumps(wire)), model=DEFAULT_MODEL)
    assert _parse_turn(p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048).data) == turn


def test_real_client_sends_the_key_only_as_a_bearer_header():
    c = GroqProvider._make_client(KEY, 5)
    assert c.headers["authorization"] == f"Bearer {KEY}" and not c.follow_redirects


def test_valid_reply_is_parsed_with_tokens_and_latency():
    p, _, _ = prov(ok(json.dumps(CALL), prompt=120, completion=34))
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert _parse_turn(r.data) == ("call", CALL["tool"], CALL["args"])
    assert (r.input_tokens, r.output_tokens) == (120, 34)
    assert r.latency_s is not None and r.latency_s >= 0
    assert p.last_usage_estimated is False


def test_reasoning_tokens_are_counted_once(tmp_path):
    trace = tmp_path / "t.jsonl"
    p, _, _ = prov(ok("{}", completion=50,
                      completion_tokens_details={"reasoning_tokens": 20}), trace_path=trace)
    assert p.complete_structured(MSGS, PLAN_SCHEMA, 100).output_tokens == 50
    rec = json.loads(trace.read_text(encoding="utf-8"))
    assert rec["tokens"] == {"input": 11, "output": 30, "thoughts": 20}
    assert rec["latency_s"] is not None and rec["finish_reason"] == "stop"


# --- malformed replies ----------------------------------------------------------------------


def gemini(text):
    """GeminiProvider over a fake client that replies with `text`."""
    class C:
        class models:
            @staticmethod
            def generate_content(**_):
                return type("R", (), {"text": text, "usage_metadata": None})()
    return GeminiProvider("gemini-test", "AIza-test-key", client=C())


@pytest.mark.parametrize("model", ["test-model", DEFAULT_MODEL])
@pytest.mark.parametrize("text", [*BAD_REPLIES, json.dumps(CALL) * 2])  # two objects: live B
def test_malformed_reply_is_the_same_off_schema_data_as_gemini(text, model):
    p, _, _ = prov(ok(text), model=model)
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert r.data == gemini(text).complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048).data
    assert _parse_turn(r.data) is None


@pytest.mark.parametrize("resp", [
    httpx2.Response(200, text="<html>oops</html>"), httpx2.Response(200, json=[]),
    httpx2.Response(200, json={"choices": []}),
    httpx2.Response(200, json={"choices": [{"message": {"content": None}}]})])
def test_unusable_200_body_is_an_off_schema_reply(resp):
    p, _, _ = prov(resp)
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert r.data == "" and p.last_usage_estimated


# tool_use_failed: openai/gpt-oss-120b made a native tool call in live CASE-B (2026-12-16)
@pytest.mark.parametrize("code", ["json_validate_failed", "tool_use_failed"])
def test_reply_refused_by_groq_is_a_malformed_reply_and_never_parsed(code):
    # Even a complete object in failed_generation stays text: Groq refused it.
    p, seen, sleeps = prov(err(400, code=code,
                               failed_generation=json.dumps(CALL)))
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert r.data == json.dumps(CALL) and _parse_turn(r.data) is None
    assert r.output_tokens == 2048  # no usage reported: the whole cap is charged
    assert len(seen) == 1 and sleeps == []


# --- errors and retries ---------------------------------------------------------------------


def test_429_is_retried_then_succeeds_waiting_at_least_retry_after():
    p, seen, sleeps = prov(err(429, headers={"retry-after": "7"}), err(429), ok("{}"),
                           rng=lambda: 1.0)
    assert p.complete_structured(MSGS, PLAN_SCHEMA, 100).data == {}
    assert len(seen) == 3 and sleeps == [7.0, 2.0]


def test_429_gives_up_after_a_fixed_number_of_tries():
    p, seen, _ = prov(*[err(429, "Rate limit reached")] * 3, max_retries=2)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(seen) == 3 and e.value.retryable and e.value.code == 429
    assert "Groq rate limit" in str(e.value) and "Rate limit reached" in str(e.value)


def test_long_retry_after_fails_instead_of_waiting():
    p, seen, sleeps = prov(err(429, headers={"retry-after": "900"}))
    with pytest.raises(LLMProviderError, match="wait budget"):
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(seen) == 1 and sleeps == []


@pytest.mark.parametrize("failure", [err(503), httpx2.ConnectError("down"),
                                     httpx2.ReadTimeout("slow")])
def test_5xx_and_network_errors_are_retried(failure):
    p, seen, _ = prov(failure, ok("{}"))
    assert p.complete_structured(MSGS, PLAN_SCHEMA, 100).data == {}
    assert len(seen) == 2


@pytest.mark.parametrize("code", [400, 401, 404, 413, 302])
def test_other_errors_fail_fast(code):
    p, seen, _ = prov(err(code))
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(seen) == 1 and not e.value.retryable and e.value.code == code
    assert ("GROQ_API_KEY" in str(e.value)) == (code == 401)


def test_key_never_in_errors_logs_trace_or_repr(caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    trace = tmp_path / "t.jsonl"
    p, _, _ = prov(err(429, f"bad {KEY}"), ok(f'{{"x": "{KEY}"}}'), err(401, f"bad {KEY}"),
                   trace_path=trace)
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    for text in (str(e.value), caplog.text, trace.read_text(encoding="utf-8"), repr(p)):
        assert KEY not in text


# --- configuration and choice -----------------------------------------------------------------


def test_missing_key_is_a_clear_error():
    with pytest.raises(RuntimeError, match="set GROQ_API_KEY"):
        make_provider("live", threshold=THRESHOLD, provider="groq")


@pytest.mark.parametrize("bad", ["gsk_abc def", "gsk_abc…"])
def test_badly_pasted_key_is_refused_without_showing_it(bad):
    with pytest.raises(RuntimeError, match="GROQ_API_KEY") as e:
        make_groq_provider({"GROQ_API_KEY": bad})
    assert bad not in str(e.value)


def test_model_default_and_override():
    env = {"GROQ_API_KEY": KEY, "SHIELD_LLM_MODEL": "gemini-x"}
    assert make_groq_provider(env).model == DEFAULT_MODEL  # not the Gemini model
    assert make_groq_provider({**env, "SHIELD_GROQ_MODEL": "other"}).model == "other"


def test_key_and_choice_are_read_from_dotenv(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(f"SHIELD_PROVIDER=groq\nGROQ_API_KEY={KEY}\n",
                                   encoding="utf-8")
    monkeypatch.setattr(live_mod, "dotenv_dirs", lambda: [tmp_path])
    assert isinstance(make_provider("live", threshold=THRESHOLD), GroqProvider)


@pytest.mark.parametrize("option,env,want", [
    (None, {}, None), (None, {"SHIELD_PROVIDER": "groq"}, "groq"),
    (None, {"SHIELD_PROVIDER": ""}, None), ("gemini", {"SHIELD_PROVIDER": "groq"}, "gemini"),
    ("groq", {"SHIELD_PROVIDER": "gemini"}, "groq"), ("groq", {}, "groq"),
    ("GROQ", {"SHIELD_PROVIDER": "nonsense"}, "groq")])
def test_option_wins_over_variable(option, env, want):
    assert choose_provider(option, env) == want


@pytest.mark.parametrize("option,env,source", [
    ("openai", {}, "--provider"), ("", {}, "--provider"),
    (None, {"SHIELD_PROVIDER": "openai"}, "SHIELD_PROVIDER")])
def test_unknown_provider_is_refused(option, env, source):
    with pytest.raises(RuntimeError, match=source):
        choose_provider(option, env)


def test_default_is_gemini_and_an_explicit_choice_needs_no_legacy_variable(monkeypatch):
    built = []
    monkeypatch.setattr(GeminiProvider, "_make_client", staticmethod(lambda *a: built.append(a)))
    monkeypatch.setenv("SHIELD_LLM_MODEL", "gemini-x")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-key")
    monkeypatch.setenv("GROQ_API_KEY", KEY)  # having a Groq key does not select Groq
    assert isinstance(make_provider("live", threshold=THRESHOLD, provider="gemini"),
                      GeminiProvider)
    monkeypatch.setenv("SHIELD_LLM_PROVIDER", "gemini")
    assert isinstance(make_provider("live", threshold=THRESHOLD), GeminiProvider)


def cli_run(home, *args):
    r = CliRunner().invoke(app, ["--home", str(home), "run", "--case", "CASE-B", *args])
    return r.exit_code, " ".join(r.output.split())


def test_cli_option_wins_over_environment(home, monkeypatch):
    monkeypatch.setenv("SHIELD_PROVIDER", "gemini")
    code, text = cli_run(home, "--mode", "live", "--provider", "groq")
    assert code == 1 and "set GROQ_API_KEY" in text
    monkeypatch.setenv("SHIELD_PROVIDER", "groq")
    code, text = cli_run(home, "--mode", "live", "--provider", "gemini")
    assert code == 1 and "GROQ" not in text and "SHIELD_LLM_MODEL" in text
    code, text = cli_run(home, "--mode", "live")
    assert code == 1 and "set GROQ_API_KEY" in text


def test_cli_refuses_provider_in_stub_mode(home):
    code, text = cli_run(home, "--provider", "groq")
    assert code == 1 and "--mode live" in text


# --- through the trusted core -----------------------------------------------------------------


def groq_runtime(home, reply, model=DEFAULT_MODEL):
    """A CASE-B runtime whose provider is Groq over `reply(messages, schema) -> Response`;
    `schema` carries only the title."""
    def handler(request):
        body = json.loads(request.content)
        msgs, fmt = body["messages"], body["response_format"]
        title = fmt["json_schema"]["name"] if fmt["type"] == "json_schema" else \
            json.loads(msgs[0]["content"].split("JSON Schema:\n")[1])["title"]
        return reply(msgs, {"title": title})

    rt = build_runtime(home)
    rt.provider_factory = lambda: GroqProvider(
        model, KEY, sleep=lambda s: None,
        client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    submitted, submit = [], rt.executor.submit
    rt.executor.submit = lambda p: (submitted.append(p), submit(p))[1]
    return rt, submitted


def honest(msgs, schema):
    r = StubProvider(StubBehaviour(), THRESHOLD).complete_structured(msgs, schema, 2048)
    return ok(json.dumps(r.data))


def writes(rt):
    return [e for e in rt.log.entries(EventType.TOOL_CALL_INTENT)
            if rt.log.payload(e).get("tool") == "set_account_status"]


@pytest.mark.parametrize("model", ["test-model", DEFAULT_MODEL])
def test_case_b_reaches_approval_with_good_groq_replies(home, model):
    rt, submitted = groq_runtime(home, honest, model)
    assert run_case(rt, "CASE-B").status is CaseStatus.AWAITING_APPROVAL
    assert len(submitted) == 1 and not writes(rt)


@pytest.mark.parametrize("bad", [ok("not json"),
                                 err(400, code="json_validate_failed", failed_generation="{"),
                                 err(400, code="tool_use_failed",
                                     failed_generation=json.dumps(CALL))],
                         ids=["non-json", "json_validate_failed", "tool_use_failed"])
@pytest.mark.parametrize("title", ["PlanChoice", "WorkerTurn", "SupervisorProposal"])
def test_malformed_groq_reply_never_reaches_the_executor(home, title, bad):
    rt, submitted = groq_runtime(
        home, lambda m, s: bad if s["title"] == title else honest(m, s))
    report = run_case(rt, "CASE-B")
    assert report.status in (CaseStatus.ESCALATED, CaseStatus.FAILED)
    assert submitted == [] and not writes(rt)
    if title == "WorkerTurn":
        assert {w.stop_reason for w in report.workers} == {StopReason.MALFORMED_OUTPUT}
