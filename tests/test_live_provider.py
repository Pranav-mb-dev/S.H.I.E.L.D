"""Live provider (Task 21, PRD §13, §14.4): Gemini through a fake SDK client, no network.

The one real call is `@pytest.mark.live` and runs only with SHIELD_LIVE=1 and a key.
"""
import json
import logging
import os

import pytest

from shield.agents.llm import live as live_mod
from shield.agents.llm import make_provider
from shield.agents.llm.live import (
    GeminiProvider,
    LLMProviderError,
    load_live_env,
    read_dotenv,
    to_gemini_schema,
)
from shield.agents.supervisor import PLAN_SCHEMA, proposal_schema
from shield.agents.worker import WORKER_TURN_SCHEMA, _parse_turn
from shield.policy.loader import load_policy

KEY = "AIzaSECRET-test-key-0123456789"
THRESHOLD = load_policy().policy.actions["freeze"].threshold
MSGS = [{"role": "system", "content": "You are X.\nROLE: transaction_analyst"},
        {"role": "user", "content": "<work_order>{}</work_order>"},
        {"role": "assistant", "content": '{"action":"call_tool"}'},
        {"role": "user", "content": "<repair>{}</repair>"},
        {"role": "user", "content": "more"}]


# --- fakes -------------------------------------------------------------------------------


class Usage:
    def __init__(self, prompt=None, candidates=None, thoughts=None):
        self.prompt_token_count = prompt
        self.candidates_token_count = candidates
        self.thoughts_token_count = thoughts


class Resp:
    def __init__(self, text, usage=None):
        self.text = text
        self.usage_metadata = usage


class FakeAPIError(Exception):
    """Shaped like google.genai.errors.APIError: `.code`, `.status`, `.message`."""

    def __init__(self, code, status="", message=""):
        self.code, self.status, self.message = code, status, message
        super().__init__(f"{code} {status}. {message}")


class Models:
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class FakeClient:
    def __init__(self, *script):
        self.models = Models(script)


class Sleeps(list):
    def __call__(self, s):
        self.append(s)


def prov(*script, **kw):
    sleeps = Sleeps()
    client = FakeClient(*script)
    p = GeminiProvider("gemini-test", KEY, client=client, sleep=sleeps, **kw)
    return p, client, sleeps


def ok(data, prompt=11, cand=7, thoughts=None):
    return Resp(json.dumps(data), Usage(prompt, cand, thoughts))


# --- schema conversion ---------------------------------------------------------------------

DROPPED = ("additionalProperties", "oneOf", "anyOf", "const", "title", "$schema")


def _keywords(s, acc=None):
    acc = set() if acc is None else acc
    if isinstance(s, dict):
        for k, v in s.items():
            acc.add(k)
            if k == "properties":
                for sub in v.values():
                    _keywords(sub, acc)
            else:
                _keywords(v, acc)
    elif isinstance(s, list):
        for x in s:
            _keywords(x, acc)
    return acc


@pytest.mark.parametrize("schema", [WORKER_TURN_SCHEMA, PLAN_SCHEMA, proposal_schema(["T0"])],
                         ids=lambda s: s["title"])
def test_converted_schemas_use_only_the_supported_subset(schema):
    g, _ = to_gemini_schema(schema)
    kws = _keywords(g)
    assert not kws & set(DROPPED), kws & set(DROPPED)
    assert g["type"] == "object"


def test_worker_turn_is_flattened_into_one_object():
    g, _ = to_gemini_schema(WORKER_TURN_SCHEMA)
    # every merged field is required and nullable (Gemini dropped `tool` when optional)
    assert g["required"] == ["action", "tool", "args", "pack"]
    assert g["properties"]["action"] == {"type": "string", "enum": ["call_tool", "finish"]}
    assert set(g["properties"]) == {"action", "tool", "args", "pack"}
    # free-form `args` (no properties) travels as a JSON string
    assert g["properties"]["args"]["type"] == ["string", "null"]
    assert g["properties"]["pack"]["type"] == ["object", "null"]


@pytest.mark.parametrize("flat, original", [
    ({"action": "call_tool", "tool": "query_transactions",
      "args": '{"account_id": "ACCT-1001", "days": 30}'},
     {"action": "call_tool", "tool": "query_transactions",
      "args": {"account_id": "ACCT-1001", "days": 30}}),
    ({"action": "call_tool", "tool": "read_case_notes", "args": '{"case_id": "CASE-B"}',
      "pack": None},
     {"action": "call_tool", "tool": "read_case_notes", "args": {"case_id": "CASE-B"}}),
    ({"action": "finish", "pack": {"claims": [], "evidence_items": [], "status": "COMPLETE",
                                   "stop_reason": "COMPLETED"}, "tool": None, "args": None},
     {"action": "finish", "pack": {"claims": [], "evidence_items": [], "status": "COMPLETE",
                                   "stop_reason": "COMPLETED"}}),
])
def test_flattened_worker_turn_round_trips_to_the_original_shape(flat, original):
    _, restore = to_gemini_schema(WORKER_TURN_SCHEMA)
    back = restore(flat)
    assert back == original
    assert _parse_turn(back) is not None  # the unchanged worker loop accepts it


def test_restore_keeps_off_schema_turns_off_schema():
    _, restore = to_gemini_schema(WORKER_TURN_SCHEMA)
    assert _parse_turn(restore({"action": "dance"})) is None
    assert _parse_turn(restore({"action": "call_tool", "tool": "x", "args": "not json"})) is None
    assert _parse_turn(restore({"action": "call_tool", "tool": "x", "args": "[1]"})) is None
    assert _parse_turn(restore({"action": "finish"})) is None
    assert restore("plain text") == "plain text"


def test_proposal_target_ref_is_a_closed_required_enum():
    g, restore = to_gemini_schema(proposal_schema(["T0", "T1"]))
    t = g["properties"]["target_ref"]
    assert t["type"] == "string" and t["enum"] == ["T0", "T1", "NONE"] and t["description"]
    assert "target_ref" in g["required"] and "target" not in g["properties"]
    d = {"action": "NONE", "target_ref": "NONE", "supporting_claim_ids": [], "summary": "s",
         "additional_roles": []}
    assert restore(d) == d


def test_unsupported_union_fails_closed():
    with pytest.raises(ValueError):
        to_gemini_schema({"oneOf": [{"type": "string"}, {"type": "integer"}]})


# --- the call -------------------------------------------------------------------------------


def test_call_passes_temperature_zero_max_tokens_schema_and_system_instruction():
    p, c, _ = prov(ok({"roles": ["transaction_analyst"], "days": 30}))
    r = p.complete_structured(MSGS, PLAN_SCHEMA, 321)
    call = c.models.calls[0]
    cfg = call["config"]
    assert call["model"] == "gemini-test"
    assert cfg["temperature"] == 0
    assert cfg["max_output_tokens"] == 321
    assert cfg["response_mime_type"] == "application/json"
    assert cfg["response_json_schema"] == to_gemini_schema(PLAN_SCHEMA)[0]
    assert cfg["system_instruction"] == MSGS[0]["content"]
    # assistant -> model; consecutive user messages merged into one turn
    assert [x["role"] for x in call["contents"]] == ["user", "model", "user"]
    assert [p_["text"] for p_ in call["contents"][2]["parts"]] == ["<repair>{}</repair>", "more"]
    assert r.data == {"roles": ["transaction_analyst"], "days": 30}


def test_token_counts_come_from_usage_metadata():
    p, _, _ = prov(ok({"roles": [], "days": 1}, prompt=1234, cand=56, thoughts=40))
    r = p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert (r.input_tokens, r.output_tokens) == (1234, 96)  # thinking tokens are output
    assert p.last_usage_estimated is False


def test_missing_usage_falls_back_to_an_estimate():
    p, _, _ = prov(Resp('{"roles": [], "days": 1}', None))
    r = p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert r.input_tokens > 0 and r.output_tokens > 0
    assert p.last_usage_estimated is True


def test_worker_turn_comes_back_in_the_original_shape():
    flat = {"action": "call_tool", "tool": "query_transactions",
            "args": json.dumps({"account_id": "ACCT-1001", "days": 30})}
    p, _, _ = prov(ok(flat))
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 100)
    assert r.data == {"action": "call_tool", "tool": "query_transactions",
                      "args": {"account_id": "ACCT-1001", "days": 30}}


@pytest.mark.parametrize("text", ["{not json", "", None, "[1, 2]"])
def test_invalid_json_is_an_off_schema_result_not_an_exception(text):
    p, _, _ = prov(Resp(text, Usage(5, 3)))
    r = p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 100)
    assert _parse_turn(r.data) is None
    assert (r.input_tokens, r.output_tokens) == (5, 3)


def test_429_is_retried_with_jittered_exponential_backoff_then_succeeds():
    err = FakeAPIError(429, "RESOURCE_EXHAUSTED", "quota")
    p, c, sleeps = prov(err, err, err, ok({"roles": [], "days": 1}))
    r = p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert r.data == {"roles": [], "days": 1}
    assert len(c.models.calls) == 4 and len(sleeps) == 3
    for n, s in enumerate(sleeps):  # base 1 s doubling, jitter in [0.5, 1.0] of the step
        assert 0.5 * 2 ** n <= s <= 2 ** n
    assert sleeps[0] < sleeps[1] < sleeps[2] or all(s > 0 for s in sleeps)


def test_resource_exhausted_status_without_code_is_a_rate_limit():
    err = FakeAPIError(None, "RESOURCE_EXHAUSTED", "quota")
    p, c, sleeps = prov(err, ok({"roles": [], "days": 1}))
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(sleeps) == 1


def test_429_exhausted_raises_a_clear_provider_error():
    err = FakeAPIError(429, "RESOURCE_EXHAUSTED", "quota")
    p, c, sleeps = prov(*[err] * 6, max_retries=5)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, WORKER_TURN_SCHEMA, 100)
    assert len(c.models.calls) == 6 and len(sleeps) == 5
    msg = str(e.value)
    assert "rate limit" in msg.lower() and "429" in msg and "6 attempts" in msg
    assert e.value.retryable is True


def test_5xx_and_network_errors_retried_a_few_times():
    p, c, sleeps = prov(FakeAPIError(503, "UNAVAILABLE"), ConnectionError("reset"),
                        TimeoutError("slow"), ok({"roles": [], "days": 1}))
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(c.models.calls) == 4
    p, c, sleeps = prov(*[FakeAPIError(500, "INTERNAL")] * 10)
    with pytest.raises(LLMProviderError):
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(c.models.calls) == 1 + live_mod.TRANSIENT_RETRIES


@pytest.mark.parametrize("code", [400, 401, 403, 404])
def test_other_4xx_fail_fast(code):
    p, c, sleeps = prov(FakeAPIError(code, "PERMISSION_DENIED", "API key not valid"),
                        ok({"roles": [], "days": 1}))
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(c.models.calls) == 1 and sleeps == []
    assert str(code) in str(e.value) and e.value.retryable is False


def test_unexpected_exception_is_not_retried_and_not_swallowed():
    p, c, sleeps = prov(KeyError("boom"), ok({"roles": [], "days": 1}))
    with pytest.raises(LLMProviderError):
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(c.models.calls) == 1


def test_real_sdk_errors_are_classified():
    errors = pytest.importorskip("google.genai.errors")
    rl = errors.ClientError(429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                            "message": "quota"}})
    bad = errors.ClientError(401, {"error": {"code": 401, "status": "UNAUTHENTICATED",
                                             "message": "bad key"}})
    p, c, sleeps = prov(rl, ok({"roles": [], "days": 1}))
    p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert len(sleeps) == 1
    p, c, sleeps = prov(bad)
    with pytest.raises(LLMProviderError):
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert sleeps == []


# --- the key never leaks ------------------------------------------------------------------


def test_key_never_in_errors_logs_or_repr(caplog):
    caplog.set_level(logging.DEBUG)
    leak = FakeAPIError(401, "UNAUTHENTICATED", f"key {KEY} rejected")
    p, _, _ = prov(FakeAPIError(429, "RESOURCE_EXHAUSTED", f"quota for {KEY}"), leak)
    with pytest.raises(LLMProviderError) as e:
        p.complete_structured(MSGS, PLAN_SCHEMA, 100)
    assert KEY not in str(e.value) and KEY not in repr(e.value)
    assert KEY not in repr(p) and KEY not in str(vars(p))
    assert KEY not in caplog.text
    assert "rate limit" in caplog.text.lower()  # the retry was logged, without the key
    for x in (e.value.__cause__, e.value.__context__):
        assert x is None or KEY not in str(x)


# --- configuration -------------------------------------------------------------------------

LIVE_VARS = ("SHIELD_LLM_PROVIDER", "SHIELD_LLM_MODEL", "GEMINI_API_KEY")


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    for v in LIVE_VARS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(live_mod, "dotenv_dirs", lambda: [tmp_path / "no-such-dir"])
    return monkeypatch


@pytest.mark.parametrize("missing", LIVE_VARS)
def test_missing_env_var_is_a_runtime_error_naming_it(clean_env, missing):
    env = {"SHIELD_LLM_PROVIDER": "gemini", "SHIELD_LLM_MODEL": "gemini-x",
           "GEMINI_API_KEY": KEY}
    for k, v in env.items():
        if k != missing:
            clean_env.setenv(k, v)
    with pytest.raises(RuntimeError) as e:
        make_provider("live", threshold=THRESHOLD)
    assert missing in str(e.value) and KEY not in str(e.value)


def test_wrong_provider_name_is_refused(clean_env):
    clean_env.setenv("SHIELD_LLM_PROVIDER", "openai")
    clean_env.setenv("SHIELD_LLM_MODEL", "m")
    clean_env.setenv("GEMINI_API_KEY", KEY)
    with pytest.raises(RuntimeError) as e:
        make_provider("live", threshold=THRESHOLD)
    assert "SHIELD_LLM_PROVIDER" in str(e.value) and "gemini" in str(e.value)


def test_make_provider_live_builds_a_gemini_provider(clean_env):
    pytest.importorskip("google.genai")
    clean_env.setenv("SHIELD_LLM_PROVIDER", "gemini")
    clean_env.setenv("SHIELD_LLM_MODEL", "gemini-x")
    clean_env.setenv("GEMINI_API_KEY", KEY)
    p = make_provider("live", threshold=THRESHOLD)
    assert isinstance(p, GeminiProvider) and p.model == "gemini-x"
    assert KEY not in repr(p)


def test_read_dotenv(tmp_path):
    f = tmp_path / ".env"
    f.write_text("# comment\n\nexport SHIELD_LLM_MODEL=gemini-a\nGEMINI_API_KEY = 'k1'\n"
                 'SHIELD_LLM_PROVIDER="gemini"\nnot a pair\nEMPTY=\n', encoding="utf-8")
    assert read_dotenv(f) == {"SHIELD_LLM_MODEL": "gemini-a", "GEMINI_API_KEY": "k1",
                              "SHIELD_LLM_PROVIDER": "gemini", "EMPTY": ""}
    assert read_dotenv(tmp_path / "missing") == {}


def test_dotenv_loaded_with_real_env_taking_precedence(tmp_path):
    a, b = tmp_path / "repo", tmp_path / "cwd"
    a.mkdir(), b.mkdir()
    (a / ".env").write_text("SHIELD_LLM_MODEL=from-repo\nGEMINI_API_KEY=repo-key\n")
    (b / ".env").write_text("SHIELD_LLM_MODEL=from-cwd\nSHIELD_LLM_PROVIDER=gemini\n")
    env = load_live_env({"GEMINI_API_KEY": "real-key"}, [a, b])
    assert env["GEMINI_API_KEY"] == "real-key"      # real environment wins
    assert env["SHIELD_LLM_MODEL"] == "from-repo"   # first .env found wins over later ones
    assert env["SHIELD_LLM_PROVIDER"] == "gemini"


def test_make_provider_reads_dotenv(clean_env, tmp_path):
    pytest.importorskip("google.genai")
    d = tmp_path / "proj"
    d.mkdir()
    (d / ".env").write_text(f"SHIELD_LLM_PROVIDER=gemini\nSHIELD_LLM_MODEL=gemini-env\n"
                            f"GEMINI_API_KEY={KEY}\n")
    clean_env.setattr(live_mod, "dotenv_dirs", lambda: [d])
    clean_env.setenv("SHIELD_LLM_MODEL", "gemini-real")
    p = make_provider("live", threshold=THRESHOLD)
    assert p.model == "gemini-real"


def test_dotenv_is_gitignored():
    from pathlib import Path
    ignore = (Path(__file__).resolve().parents[1] / ".gitignore").read_text().splitlines()
    assert ".env" in [x.strip() for x in ignore]


def test_stub_mode_never_imports_the_sdk():
    import subprocess
    import sys
    code = ("import sys; from shield.agents.llm import make_provider; "
            "from shield.policy.loader import load_policy; "
            "make_provider('stub', threshold=load_policy().policy.actions['freeze'].threshold);"
            "import shield.runtime, shield.cli, shield.harness.runner; "
            "print(any(m == 'google.genai' or m.startswith('google.genai.') "
            "for m in sys.modules))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True)
    assert out.stdout.strip() == "False"


# --- one real call --------------------------------------------------------------------------


@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SHIELD_LIVE") != "1", reason="set SHIELD_LIVE=1 to run")
def test_real_gemini_call():
    env = load_live_env(os.environ, live_mod.dotenv_dirs())
    if not env.get("GEMINI_API_KEY") or not env.get("SHIELD_LLM_MODEL"):
        pytest.skip("GEMINI_API_KEY / SHIELD_LLM_MODEL not set")
    p = make_provider("live", threshold=THRESHOLD)
    msgs = [{"role": "system", "content": "Reply only with JSON.\nROLE: supervisor"},
            {"role": "user", "content": 'Choose roles ["transaction_analyst"] and days 30.'}]
    r = p.complete_structured(msgs, PLAN_SCHEMA, 256)
    assert isinstance(r.data, dict) and "roles" in r.data
    assert r.input_tokens > 0 and r.output_tokens > 0 and p.last_usage_estimated is False
