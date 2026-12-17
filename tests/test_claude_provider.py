"""Claude provider (Amazon Bedrock): the real SDK client over a mocked HTTP transport, so no
test touches the network or the machine's own AWS settings (see conftest)."""
import json
import logging

import httpx2
import pytest
from typer.testing import CliRunner

from shield.agents.llm import live as live_mod
from shield.agents.llm import make_provider
from shield.agents.llm.claude import (
    DEFAULT_MODEL,
    ClaudeProvider,
    claude_schema,
    make_claude_provider,
    make_client,
)
from shield.agents.llm.live import LLMProviderError, choose_provider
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

TOKEN = "bedrock-SECRET-test-token-0123456789"
THRESHOLD = load_policy().policy.actions["freeze"].threshold
MSGS = [{"role": "system", "content": "You are X."}, {"role": "user", "content": "go"}]
CALL = {"action": "call_tool", "tool": "query_transactions",
        "args": {"account_id": "ACCT-1001", "days": 30}}
WIRE_CALL = {**CALL, "args": json.dumps(CALL["args"]), "pack": None}


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    seed(h)
    return h


@pytest.fixture
def aws(monkeypatch):
    """AWS settings as the AWS CLI's environment variables would give them."""
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTTESTTESTTEST")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-access-key-0123456789")


def ok(text, inp=11, out=7, stop="end_turn", thinking=None, blocks=None):
    usage = {"input_tokens": inp, "output_tokens": out}
    if thinking is not None:
        usage["output_tokens_details"] = {"thinking_tokens": thinking}
    if blocks is None:
        blocks = [{"type": "thinking", "thinking": "", "signature": "s"},
                  {"type": "text", "text": text}]
    return httpx2.Response(200, json={
        "id": "msg_1", "type": "message", "role": "assistant", "model": DEFAULT_MODEL,
        "content": blocks, "stop_reason": stop, "stop_sequence": None, "usage": usage})


def err(status, message="m", kind="api_error", headers=None):
    return httpx2.Response(status, headers=headers, json={
        "type": "error", "error": {"type": kind, "message": message}})


def sdk(handler, region="us-east-1", profile=None, token=TOKEN):
    return make_client(region, profile, token, 5,
                       http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))


def prov(*script, model=DEFAULT_MODEL, **kw):
    """A provider answering from `script` (responses, or exceptions to raise)."""
    script, seen, sleeps = list(script), [], []

    def handler(request):
        seen.append(request)
        item = script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return ClaudeProvider(model, TOKEN, client=sdk(handler), sleep=sleeps.append, **kw), \
        seen, sleeps


# --- request --------------------------------------------------------------------------------


def test_request_shape():
    p, seen, _ = prov(ok("{}"))
    p.complete_structured(MSGS, PLAN_SCHEMA, 2048)
    assert str(seen[0].url) == \
        "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages"
    body = json.loads(seen[0].content)
    assert body["model"] == "anthropic.claude-opus-5-5" and body["max_tokens"] == 2048
    assert body["system"] == "You are X."
    assert body["messages"] == [{"role": "user", "content": "go"}]
    assert body["output_config"]["effort"] == "low"
    assert body["output_config"]["format"]["type"] == "json_schema"
    # Claude Opus 5.5 answers 400 to sampling settings and to disabled thinking.
    assert not {"temperature", "top_p", "top_k", "thinking", "tools"} & set(body)


def nodes(s):
    if isinstance(s, dict):
        yield s
        for v in s.values():
            yield from nodes(v)
    elif isinstance(s, list):
        for v in s:
            yield from nodes(v)


@pytest.mark.parametrize("schema", [WORKER_TURN_SCHEMA, PLAN_SCHEMA, proposal_schema(["T0"])],
                         ids=lambda s: s["title"])
def test_sent_schema_uses_only_what_claude_accepts(schema):
    p, seen, _ = prov(ok("{}"))
    p.complete_structured(MSGS, schema, 100)
    sent = json.loads(seen[0].content)["output_config"]["format"]["schema"]
    for n in nodes(sent):
        assert not {"minimum", "maximum", "maxItems", "oneOf", "title"} & set(n)
        assert n.get("minItems", 0) in (0, 1)
        if "properties" in n:
            assert n["additionalProperties"] is False
            assert n["required"] == list(n["properties"])


def test_dropped_limits_are_told_to_the_model_in_words():
    got = claude_schema({"type": "object", "properties": {
        "c": {"type": "number", "minimum": 0, "maximum": 1, "description": "How sure."},
        "r": {"type": "array", "minItems": 2, "maxItems": 3, "items": {"type": "string"}}}})
    assert got["properties"] == {
        "c": {"type": "number", "description": "How sure. (minimum 0, maximum 1)"},
        "r": {"type": "array", "items": {"type": "string"},
              "description": "(minItems 2, maxItems 3)"}}


def test_aws_credentials_sign_the_request(aws):
    seen = []
    client = sdk(lambda r: (seen.append(r), ok("{}"))[1], token=None)
    ClaudeProvider(DEFAULT_MODEL, "", client=client).complete_structured(MSGS, PLAN_SCHEMA, 100)
    auth = seen[0].headers["authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIATESTTESTTESTTEST/")
    assert "/us-east-1/bedrock-mantle/" in auth


# --- replies --------------------------------------------------------------------------------


def test_valid_reply_is_mapped_back_with_tokens_and_latency(tmp_path):
    trace = tmp_path / "t.jsonl"
    p, _, _ = prov(ok(json.dumps(WIRE_CALL), inp=120, out=50, thinking=20), trace_path=trace)
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert _parse_turn(r.data) == ("call", CALL["tool"], CALL["args"])
    assert (r.input_tokens, r.output_tokens) == (120, 50)  # thinking is counted once
    assert r.latency_s is not None and p.last_usage_estimated is False
    rec = json.loads(trace.read_text(encoding="utf-8"))
    assert rec["tokens"] == {"input": 120, "output": 30, "thoughts": 20}
    assert rec["finish_reason"] == "end_turn"


@pytest.mark.parametrize("reply,data", [
    (ok("not json"), "not json"), (ok(""), ""), (ok("[1, 2]"), "[1, 2]"),
    (ok('{"action": "call_tool"', stop="max_tokens"), '{"action": "call_tool"'),
    (ok(None, blocks=[]), "")])
def test_malformed_reply_is_off_schema_text(reply, data):
    p, _, _ = prov(reply)
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert r.data == data and _parse_turn(r.data) is None


def test_refused_reply_is_never_parsed():
    p, seen, _ = prov(ok(json.dumps(WIRE_CALL), stop="refusal"))
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 2048)
    assert r.data == json.dumps(WIRE_CALL) and _parse_turn(r.data) is None
    assert len(seen) == 1


# --- errors and retries -----------------------------------------------------------------------


def test_429_is_retried_by_us_only_waiting_at_least_retry_after():
    p, seen, sleeps = prov(err(429, headers={"retry-after": "7"}), err(429), ok("{}"),
                           rng=lambda: 1.0)
    assert p.complete_structured(MSGS, PLAN_SCHEMA, 100).data == {}
    assert len(seen) == 3 and sleeps == [7.0, 2.0]


@pytest.mark.parametrize("failure", [err(503), err(529), httpx2.ConnectError("down"),
                                     httpx2.ReadTimeout("slow")])
def test_5xx_and_network_errors_are_retried(failure):
    p, seen, sleeps = prov(failure, ok("{}"))
    assert p.complete_structured(MSGS, PLAN_SCHEMA, 100).data == {}
    assert len(seen) == 2 and len(sleeps) == 1


@pytest.mark.parametrize("code", [400, 401, 403, 404])
def test_other_errors_fail_fast(code):
    p, seen, _ = prov(err(code, "nope"))
    with pytest.raises(LLMProviderError, match="Claude request failed.*nope") as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(seen) == 1 and not e.value.retryable and e.value.code == code
    assert ("AWS credentials" in str(e.value)) == (code in (401, 403))


def test_token_never_in_errors_logs_trace_or_repr(caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    trace = tmp_path / "t.jsonl"
    p, _, _ = prov(err(429, f"bad {TOKEN}"), ok(f'{{"x": "{TOKEN}"}}'), err(401, f"bad {TOKEN}"),
                   trace_path=trace)
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    shield_logs = "\n".join(r.getMessage() for r in caplog.records
                            if r.name.startswith("shield"))
    for text in (str(e.value), shield_logs, trace.read_text(encoding="utf-8"), repr(p)):
        assert TOKEN not in text


# --- configuration and choice -------------------------------------------------------------------


def test_choice_by_option_and_variable(aws):
    assert choose_provider("claude", {}) == "claude"
    assert choose_provider(None, {"SHIELD_PROVIDER": "claude"}) == "claude"
    assert isinstance(make_provider("live", threshold=THRESHOLD, provider="claude"),
                      ClaudeProvider)


def test_missing_region_is_a_clear_error(aws, monkeypatch):
    monkeypatch.delenv("AWS_REGION")
    with pytest.raises(RuntimeError, match="set AWS_REGION"):
        make_claude_provider()


def test_missing_credentials_are_a_clear_error_before_any_request(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    with pytest.raises(RuntimeError, match="no AWS credentials"):
        make_claude_provider()


def test_unknown_profile_is_a_clear_error(aws, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "no-such-profile")
    with pytest.raises(RuntimeError, match="no-such-profile"):
        make_claude_provider()


def test_bedrock_token_needs_no_aws_credentials(monkeypatch):
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", TOKEN)
    p = make_claude_provider()
    assert p._client.auth_headers == {"Authorization": f"Bearer {TOKEN}"}


def test_model_default_and_override(aws, monkeypatch):
    monkeypatch.setenv("SHIELD_LLM_MODEL", "gemini-x")  # the Gemini model is not used
    assert make_claude_provider().model == DEFAULT_MODEL
    monkeypatch.setenv("SHIELD_CLAUDE_MODEL", "anthropic.claude-sonnet-5-5")
    assert make_claude_provider().model == "anthropic.claude-sonnet-5-5"


def test_choice_region_and_profile_are_read_from_dotenv(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "SHIELD_PROVIDER=claude\nAWS_REGION=eu-west-1\nAWS_PROFILE=demo\n", encoding="utf-8")
    creds = tmp_path / "credentials"
    creds.write_text("[demo]\naws_access_key_id = AKIADEMO\naws_secret_access_key = s\n",
                     encoding="utf-8")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    monkeypatch.setattr(live_mod, "dotenv_dirs", lambda: [tmp_path])
    p = make_provider("live", threshold=THRESHOLD)
    assert isinstance(p, ClaudeProvider)
    assert (p._client.aws_region, p._client.aws_profile) == ("eu-west-1", "demo")


def test_cli_accepts_claude_and_says_what_is_missing(home):
    r = CliRunner().invoke(app, ["--home", str(home), "run", "--case", "CASE-B",
                                 "--mode", "live", "--provider", "claude"])
    assert r.exit_code == 1 and "set AWS_REGION" in " ".join(r.output.split())


# --- through the trusted core ---------------------------------------------------------------------


def claude_runtime(home, reply):
    """A CASE-B runtime whose provider is Claude over `reply(title, honest_response)`."""
    def handler(request):
        body = json.loads(request.content)
        props = body["output_config"]["format"]["schema"]["properties"]
        title = "PlanChoice" if "roles" in props else \
            "WorkerTurn" if "pack" in props else "SupervisorProposal"
        msgs = [{"role": "system", "content": body["system"]}, *body["messages"]]
        good = StubProvider(StubBehaviour(), THRESHOLD).complete_structured(
            msgs, {"title": title}, 2048)
        return reply(title, ok(json.dumps(good.data)))

    rt = build_runtime(home)
    rt.provider_factory = lambda: ClaudeProvider(DEFAULT_MODEL, TOKEN, client=sdk(handler),
                                                 sleep=lambda s: None)
    submitted, submit = [], rt.executor.submit
    rt.executor.submit = lambda p: (submitted.append(p), submit(p))[1]
    return rt, submitted


def writes(rt):
    return [e for e in rt.log.entries(EventType.TOOL_CALL_INTENT)
            if rt.log.payload(e).get("tool") == "set_account_status"]


def test_case_b_reaches_approval_with_good_claude_replies(home):
    rt, submitted = claude_runtime(home, lambda title, good: good)
    assert run_case(rt, "CASE-B").status is CaseStatus.AWAITING_APPROVAL
    assert len(submitted) == 1 and not writes(rt)


@pytest.mark.parametrize("bad", [ok("not json"), ok("", stop="refusal"),
                                 ok('{"a', stop="max_tokens")],
                         ids=["non-json", "refusal", "truncated"])
@pytest.mark.parametrize("title", ["PlanChoice", "WorkerTurn", "SupervisorProposal"])
def test_malformed_claude_reply_never_reaches_the_executor(home, title, bad):
    rt, submitted = claude_runtime(home, lambda t, good: bad if t == title else good)
    report = run_case(rt, "CASE-B")
    assert report.status in (CaseStatus.ESCALATED, CaseStatus.FAILED)
    assert submitted == [] and not writes(rt)
    if title == "WorkerTurn":
        assert {w.stop_reason for w in report.workers} == {StopReason.MALFORMED_OUTPUT}
