"""Opt-in live reply trace (SHIELD_LLM_TRACE): off by default, one JSON line per reply."""
import json

from shield.agents.llm import live as live_mod
from shield.agents.llm.live import GeminiProvider, make_live_provider

SCHEMA = {"title": "PlanChoice", "type": "object",
          "properties": {"days": {"type": "integer"}}, "required": ["days"]}
MSGS = [{"role": "system", "content": "sys"},
        {"role": "user", "content": "repair: pack rejected: claims.0.predicate"}]


class FR:
    name = "MAX_TOKENS"


class Cand:
    finish_reason = FR()


class Usage:
    prompt_token_count, candidates_token_count, thoughts_token_count = 100, 20, 7


def resp(text):
    return type("R", (), {"text": text, "candidates": [Cand()], "usage_metadata": Usage()})()


def client(*replies):
    q = list(replies)

    class M:
        def generate_content(self, **kw):
            return q.pop(0)
    return type("C", (), {"models": M()})()


def lines(p):
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]


def test_trace_off_by_default(tmp_path):
    p = GeminiProvider("gemini-x", "test-key-0000", client=client(resp('{"days": 3}')))
    assert p.trace_path is None
    assert p.complete_structured(MSGS, SCHEMA, 100).data == {"days": 3}
    assert list(tmp_path.iterdir()) == []


def test_trace_records_parsed_and_unparsed_replies(tmp_path):
    t = tmp_path / "sub" / "trace.jsonl"
    p = GeminiProvider("gemini-x", "test-key-0000", trace_path=t,
                       client=client(resp('{"days": 3}'), resp('{"days": 3')))
    p.complete_structured(MSGS, SCHEMA, 100)
    r2 = p.complete_structured(MSGS, SCHEMA, 100)
    assert r2.data == '{"days": 3'          # behaviour unchanged: unparsed text returned
    a, b = lines(t)
    assert a["schema"] == "PlanChoice" and a["parsed"] is True and a["data"] == {"days": 3}
    assert a["finish_reason"] == "MAX_TOKENS"
    assert a["tokens"] == {"input": 100, "output": 20, "thoughts": 7}
    assert a["last_request"]["content"].startswith("repair: pack rejected")
    assert b["parsed"] is False and b["data"] is None and b["raw_text"] == '{"days": 3'


def test_trace_redacts_the_key(tmp_path):
    t = tmp_path / "t.jsonl"
    key = "SECRET-KEY-123"
    p = GeminiProvider("gemini-x", key, trace_path=t, client=client(resp(f'"{key}"')))
    p.complete_structured(MSGS, SCHEMA, 100)
    assert key not in t.read_text(encoding="utf-8")


def test_trace_write_failure_never_breaks_a_call(tmp_path):
    blocker = tmp_path / "f"
    blocker.write_text("x")
    p = GeminiProvider("gemini-x", "test-key-0000", trace_path=blocker / "t.jsonl",
                       client=client(resp('{"days": 3}')))
    assert p.complete_structured(MSGS, SCHEMA, 100).data == {"days": 3}


def test_make_live_provider_reads_trace_var(tmp_path, monkeypatch):
    monkeypatch.setattr(GeminiProvider, "_make_client", staticmethod(lambda k, t: object()))
    env = {"SHIELD_LLM_PROVIDER": "gemini", "SHIELD_LLM_MODEL": "gemini-x",
           "GEMINI_API_KEY": "k"}
    assert make_live_provider(env).trace_path is None
    t = tmp_path / "t.jsonl"
    assert make_live_provider({**env, live_mod.TRACE_VAR: str(t)}).trace_path == t
