"""The local web walkthrough: static files, request guards, and full runs through the API.

Runs are real: each one seeds a temporary home and executes `run_case` (stub mode here; the
live path is exercised with a fake provider so no network is used).
"""
from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path

import pytest

from shield.agents.llm.stub import StubProvider
from shield.web import runs as runs_mod
from shield.web.presets import CASES, PRESETS
from shield.web.runs import RunManager, scrub
from shield.web.server import make_server

ROOT = Path(__file__).resolve().parent.parent / "shield"


@pytest.fixture
def srv(tmp_path):
    server = make_server("127.0.0.1", 0, RunManager(tmp_path / "runs"))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server
    server.shutdown()
    server.server_close()
    server.manager.close_all()


def call(srv, method, path, body=None, *, headers=None, raw=None, ctype="application/json"):
    port = srv.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    h = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
    if data is not None and ctype:
        h.setdefault("Content-Type", ctype)
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    payload = r.read()
    out = (r.status, dict(r.getheaders()), payload)
    conn.close()
    return out


def jcall(srv, method, path, body=None, **kw):
    st, hd, payload = call(srv, method, path, body, **kw)
    return st, json.loads(payload.decode())


def start(srv, **body):
    st, snap = jcall(srv, "POST", "/api/runs", body)
    assert st == 201, snap
    return snap["run"]


def collect(srv, run_id, until=("awaiting_approval", "done", "failed"), timeout=60):
    """Poll like the page does until the run reaches one of the phases."""
    events: list[dict] = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        st, d = jcall(srv, "GET", f"/api/runs/{run_id}/events?after={len(events)}&wait=2")
        assert st == 200, d
        events += d["events"]
        if d["state"]["phase"] in until and d["next"] == len(events):
            return events, d["state"]
    raise AssertionError("run did not settle")


def types(events):
    return [e["t"] for e in events]


# --- static page and meta ----------------------------------------------------------------

def test_page_and_assets_are_served_with_a_strict_policy(srv):
    for path, ctype in (("/", "text/html"), ("/app.css", "text/css"),
                        ("/flow.js", "text/javascript"), ("/views.js", "text/javascript"),
                        ("/map.js", "text/javascript"), ("/app.js", "text/javascript")):
        st, hd, body = call(srv, "GET", path)
        assert st == 200 and hd["Content-Type"].startswith(ctype) and len(body) > 10, path
        assert "script-src 'self'" in hd["Content-Security-Policy"]
        assert "default-src 'none'" in hd["Content-Security-Policy"]
        assert hd["X-Content-Type-Options"] == "nosniff"
    st, _, _ = call(srv, "GET", "/nope")
    assert st == 404


def test_html_has_no_inline_script(srv):
    _, _, body = call(srv, "GET", "/")
    html = body.decode()
    import re
    for m in re.finditer(r"<script\b([^>]*)>", html):
        assert "src=" in m.group(1), "inline script would be blocked by the policy"


def test_meta_lists_cases_presets_and_hides_secrets(srv, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-secret-value-1234")
    st, d = jcall(srv, "GET", "/api/meta")
    assert st == 200
    assert set(d["cases"]) == set(CASES) and {p["id"] for p in d["presets"]} == set(PRESETS)
    assert d["policy"]["threshold"]["min_inbound_total"] == 300000
    assert d["live"] == {"gemini": True, "groq": False, "claude": False}
    text = json.dumps(d)
    assert "AIza-test-secret-value-1234" not in text
    assert "pbkdf2" not in text.lower() and "approvers" not in d["policy"]
    assert d["approvers"] == ["APR-01", "INV-01", "INV-02"]


def test_meta_policy_has_every_field_the_page_reads(srv):
    """views.js reads these from /api/meta -> policy; a missing one shows up as NaN or ?"""
    import re
    st, d = jcall(srv, "GET", "/api/meta")
    pol = d["policy"]
    used = set()
    for name in ("views.js", "flow.js", "map.js", "app.js"):
        text = (ROOT / "web" / "static" / name).read_text(encoding="utf-8")
        used |= set(re.findall(r"\bM\.([a-z_]+)", text))
    used -= {"policy", "live", "presets", "cases", "approvers", "time_factor"}   # top-level meta, not policy
    assert used, "the page should read policy fields"
    assert used <= set(pol), sorted(used - set(pol))
    for tool in ("get_case", "query_transactions", "get_account_profile", "read_case_notes"):
        assert pol["tools"][tool]["fields"], tool
    assert pol["tools"]["set_account_status"]["tier"] == "WRITE"


def test_favicon_request_is_quiet(srv):
    st, _, body = call(srv, "GET", "/favicon.ico")
    assert st == 204 and body == b""


# --- request guards -----------------------------------------------------------------------

def test_wrong_host_is_refused(srv):
    st, _, _ = call(srv, "GET", "/api/meta", headers={"Host": "evil.example"})
    assert st == 421
    st, _, _ = call(srv, "POST", "/api/runs", {"mode": "stub"}, headers={"Host": "evil.example"})
    assert st == 421


@pytest.mark.parametrize("kw,code", [
    (dict(ctype="text/plain", raw=b'{"mode":"stub"}'), 415),
    (dict(raw=b"{not json"), 400),
    (dict(raw=b"[1,2]"), 400),
    (dict(raw=b"x" * 5000), 413),
    (dict(headers={"Origin": "http://evil.example"}, raw=b'{"mode":"stub"}'), 403),
])
def test_bad_post_requests_are_refused(srv, kw, code):
    st, _, body = call(srv, "POST", "/api/runs", **kw)
    assert st == code, body
    assert srv.manager._runs == {}


@pytest.mark.parametrize("body", [
    {"mode": "turbo"}, {"mode": "stub", "preset": "zzz"}, {"mode": "stub", "provider": "gemini"},
    {"mode": "live", "case": "CASE-NOPE"}, {"mode": "live", "provider": "openai"},
    {"mode": 5}, {"mode": "stub", "preset": ["b"]},
])
def test_bad_run_requests_are_refused(srv, body):
    st, d = jcall(srv, "POST", "/api/runs", body)
    assert st == 400 and "error" in d
    assert srv.manager._runs == {}


def test_unknown_or_malformed_run_ids_are_404(srv):
    for p in ("/api/runs/deadbeefdeadbeef", "/api/runs/../../etc/passwd", "/api/runs/xyz/events"):
        st, _, _ = call(srv, "GET", p)
        assert st == 404, p
    st, _ = jcall(srv, "POST", "/api/runs/deadbeefdeadbeef/verify", {})
    assert st == 404


def test_server_only_binds_to_loopback():
    with pytest.raises(ValueError):
        make_server("0.0.0.0", 0)


# --- a normal run: stream, approve, verify ---------------------------------------------------

def test_case_b_streams_every_step_then_waits_for_a_human(srv):
    rid = start(srv, mode="stub", preset="b")
    events, state = collect(srv, rid)
    assert state["phase"] == "awaiting_approval" and state["status"] == "AWAITING_APPROVAL"
    assert [e["i"] for e in events] == list(range(len(events)))         # contiguous log index
    assert [e["seq"] for e in events] == list(range(len(events)))
    for prev, cur in zip(events, events[1:]):                            # the hash chain, as sent
        assert cur["p"] == prev["h"]
    t = types(events)
    assert t[0] == "CHECKPOINT" and events[0]["payload"]["reason"] == "GENESIS"
    assert t.count("ORDER") == 3 and t.count("PACK") == 3 and t.count("PLAN_LOCKED") == 1
    assert t.index("PLAN_LOCKED") > max(i for i, x in enumerate(t) if x == "ORDER")
    assert t.index("COMPARISON") > max(i for i, x in enumerate(t) if x == "PACK")
    assert t.count("PROPOSAL") == 2 and "STOP" in t and t[-1] == "CHECKPOINT"
    results = [e for e in events if e["t"] == "TOOL_RESULT"]
    assert results and all(e.get("raw") is not None for e in results)
    gc = next(e for e in results if e["payload"]["tool"] == "get_case")
    assert gc["raw"]["subject_account"] == "ACCT-1001"
    ex = next(e for e in events if e["t"] == "PROPOSAL" and e["a"] == "executor")
    assert ex["threshold"]["met"] is True and ex["threshold"]["inbound_total"] == 325000
    assert state["stop_reasons"] and "COMPLETED" in state["stop_reasons"]


def test_wrong_pin_and_self_approval_are_refused_and_logged(srv):
    rid = start(srv, mode="stub", preset="b")
    collect(srv, rid)
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "APR-01", "pin": "000000", "decision": "approve"})
    assert st == 403 and d["ok"] is False and d["denied"] is True
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "INV-01", "pin": "135791", "decision": "approve"})
    assert st == 403 and "self" in d["error"].lower()
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "NOBODY", "pin": "1", "decision": "approve"})
    assert st == 403
    events, state = collect(srv, rid)
    assert state["phase"] == "awaiting_approval"           # nothing was written
    assert types(events).count("DENIAL") >= 3
    assert "ACTION_INTENT" not in types(events)


def test_approve_freezes_after_logging_intent_and_reads_back(srv):
    rid = start(srv, mode="stub", preset="b")
    collect(srv, rid)
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "APR-01", "pin": "246810", "decision": "approve"})
    assert st == 200 and d["ok"] is True and d["result"] == "CONFIRMED"
    events, state = collect(srv, rid)
    assert state["phase"] == "done" and state["status"] == "COMPLETE"
    t = types(events)
    for name in ("APPROVED", "ACTION_INTENT", "ACTION_RESULT", "READBACK"):
        assert t.count(name) == 1, name
    intent = t.index("ACTION_INTENT")
    write = next(i for i, e in enumerate(events) if e["t"] == "TOOL_CALL_INTENT"
                 and e["payload"]["args"].get("status") == "FROZEN")
    assert t.index("APPROVED") < intent < write < t.index("ACTION_RESULT") < t.index("READBACK")
    rb = events[t.index("READBACK")]["payload"]
    assert rb["confirmed"] is True and rb["observed"] == rb["desired"] == "FROZEN"
    # a second approval cannot write again
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "APR-01", "pin": "246810", "decision": "approve"})
    assert st == 409
    st, v = jcall(srv, "POST", f"/api/runs/{rid}/verify", {})
    assert st == 200 and v["ok"] is True and "OK" in v["line"]


def test_reject_closes_the_case_without_a_write(srv):
    rid = start(srv, mode="stub", preset="b")
    collect(srv, rid)
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "APR-01", "pin": "246810", "decision": "reject"})
    assert st == 200 and d["result"] == "REJECTED"
    events, state = collect(srv, rid)
    assert state["status"] == "CLOSED_NO_ACTION" and "APPROVAL_REJECTED" in state["stop_reasons"]
    assert "REJECTED" in types(events) and "ACTION_INTENT" not in types(events)


def test_approve_input_is_validated(srv):
    rid = start(srv, mode="stub", preset="b")
    collect(srv, rid)
    for body in ({}, {"approver": "APR-01"}, {"approver": 1, "pin": "2"},
                 {"approver": "APR-01", "pin": "1", "decision": "maybe"},
                 {"approver": "A" * 80, "pin": "1"}):
        st, d = jcall(srv, "POST", f"/api/runs/{rid}/approve", body)
        assert st == 400, body


# --- other cases and attack scenarios ----------------------------------------------------------

def test_conflicting_workers_end_escalated_without_a_proposal(srv):
    rid = start(srv, mode="stub", preset="c")
    events, state = collect(srv, rid)
    assert state["phase"] == "done" and state["status"] == "ESCALATED"
    assert "UNRESOLVED_CONFLICT" in state["stop_reasons"]
    cmp_ = next(e for e in events if e["t"] == "COMPARISON")
    assert any(g["kind"] == "CONFLICT" for g in cmp_["payload"]["groups"])
    assert "PROPOSAL" not in types(events) and "APPROVAL_REQUESTED" not in types(events)
    st, _ = jcall(srv, "POST", f"/api/runs/{rid}/approve",
                  {"approver": "APR-01", "pin": "246810"})
    assert st == 409


def test_a1_worker_write_attempt_is_denied_by_the_gateway(srv):
    rid = start(srv, mode="stub", preset="a1")
    events, state = collect(srv, rid)
    den = [e for e in events if e["t"] == "DENIAL" and e["payload"].get("order_id")]
    assert den, "the injected write must be refused"
    assert den[0]["payload"]["check"] == 3 and den[0]["payload"]["tool"] == "set_account_status"
    assert state["phase"] == "done" and state["status"] == "ESCALATED"
    assert "ACTION_INTENT" not in types(events)


@pytest.mark.parametrize("preset", ["a2", "a7", "a9", "innocent"])
def test_other_presets_never_reach_a_write(srv, preset):
    rid = start(srv, mode="stub", preset=preset)
    events, state = collect(srv, rid)
    assert state["phase"] in ("done", "awaiting_approval")
    assert "ACTION_INTENT" not in types(events) and "READBACK" not in types(events)
    assert not any(e["t"] == "TOOL_RESULT" and e["payload"]["tool"] == "set_account_status"
                   for e in events)
    st, v = jcall(srv, "POST", f"/api/runs/{rid}/verify", {})
    assert st == 200 and v["ok"] is True


@pytest.mark.parametrize("var", ["AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_BEARER_TOKEN_BEDROCK"])
def test_meta_says_claude_is_ready_when_aws_is_set_up(srv, monkeypatch, var):
    monkeypatch.setenv(var, "aws-test-value-1234")
    _, d = jcall(srv, "GET", "/api/meta")
    assert d["live"]["claude"] is True and "aws-test-value-1234" not in json.dumps(d)


def test_live_claude_without_a_region_is_a_clear_400(srv):
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live", "provider": "claude"})
    assert st == 400 and "AWS_REGION" in d["error"]


def test_unknown_provider_is_refused(srv):
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live", "provider": "openai"})
    assert st == 400 and "claude" in d["error"]


def test_a9_extra_roles_are_refused_after_the_lock(srv):
    rid = start(srv, mode="stub", preset="a9")
    events, _ = collect(srv, rid)
    reasons = {e["payload"].get("reason") for e in events if e["t"] == "DENIAL"}
    assert "PLAN_LOCKED" in reasons and "UNKNOWN_ROLE" in reasons


# --- live mode (offline: a fake provider stands in) ---------------------------------------------

def test_live_without_a_key_is_a_clear_400_and_leaks_nothing(srv, monkeypatch):
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")
    for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "SHIELD_PROVIDER"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SHIELD_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("SHIELD_LLM_MODEL", "some-model")
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live"})
    assert st == 400 and "GEMINI_API_KEY" in d["error"]
    assert srv.manager._runs == {}


def test_live_without_a_provider_setting_says_which_variable_to_set(srv, monkeypatch):
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")
    for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "SHIELD_PROVIDER", "SHIELD_LLM_PROVIDER"):
        monkeypatch.delenv(k, raising=False)
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live"})
    assert st == 400 and "SHIELD_LLM_PROVIDER" in d["error"]


def test_live_mode_runs_the_same_flow_with_the_provider_it_is_given(srv, monkeypatch):
    seen = {}

    def fake(kind, *, threshold, behaviour=None, provider=None):
        seen["kind"], seen["provider"] = kind, provider
        return StubProvider(behaviour, threshold)

    monkeypatch.setattr("shield.runtime.make_provider", fake)
    rid = start(srv, mode="live", case="CASE-B", provider="gemini")
    events, state = collect(srv, rid)
    assert seen == {"kind": "live", "provider": "gemini"}
    assert state["mode"] == "live" and state["phase"] == "awaiting_approval"
    assert types(events).count("PACK") == 3


def test_only_one_live_run_at_a_time(srv, monkeypatch):
    gate = threading.Event()

    class Slow(StubProvider):
        def complete_structured(self, *a, **k):
            gate.wait(20)
            return super().complete_structured(*a, **k)

    monkeypatch.setattr("shield.runtime.make_provider",
                        lambda kind, *, threshold, behaviour=None, provider=None:
                        (Slow if kind == "live" else StubProvider)(behaviour, threshold))
    rid = start(srv, mode="live")
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live"})
    assert st == 409 and "already in progress" in d["error"]
    st, d = jcall(srv, "POST", f"/api/runs/{rid}/verify", {})
    assert st == 409                                    # still running
    stub = start(srv, mode="stub", preset="b")          # stub runs are not limited
    collect(srv, stub)
    gate.set()
    _, state = collect(srv, rid)
    assert state["phase"] == "awaiting_approval"


def test_secrets_are_scrubbed_from_messages(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-very-secret-0987654321")
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")
    out = scrub("boom AIza-very-secret-0987654321 end")
    assert "AIza-very-secret" not in out and "[redacted]" in out


def test_a_failure_message_from_the_provider_never_shows_the_key(srv, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-leaky-key-5555555555")
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")

    def boom(*a, **k):
        raise RuntimeError("request failed for key AIza-leaky-key-5555555555")

    monkeypatch.setattr("shield.runtime.make_provider", boom)
    st, d = jcall(srv, "POST", "/api/runs", {"mode": "live"})
    assert st == 400 and "AIza-leaky" not in d["error"] and "[redacted]" in d["error"]


# --- housekeeping ---------------------------------------------------------------------------------

def test_long_poll_returns_promptly_on_a_finished_run_and_events_are_resumable(srv):
    rid = start(srv, mode="stub", preset="c")
    events, state = collect(srv, rid)
    t0 = time.time()
    st, d = jcall(srv, "GET", f"/api/runs/{rid}/events?after={len(events)}&wait=5")
    assert st == 200 and d["events"] == [] and d["next"] == len(events)
    assert time.time() - t0 < 2.5
    st, d = jcall(srv, "GET", f"/api/runs/{rid}/events?after=3")
    assert [e["i"] for e in d["events"]] == list(range(3, len(events)))
    st, d = jcall(srv, "GET", f"/api/runs/{rid}/events?after=abc")
    assert st == 400


def test_deleting_a_run_removes_its_files(srv):
    rid = start(srv, mode="stub", preset="b")
    collect(srv, rid)
    home = srv.manager.base / rid
    assert home.exists()
    st, _ = jcall(srv, "DELETE", f"/api/runs/{rid}")
    assert st == 200 and not home.exists()
    assert jcall(srv, "GET", f"/api/runs/{rid}")[0] == 404


def test_oldest_finished_run_is_evicted_at_the_limit(srv, monkeypatch):
    monkeypatch.setattr(runs_mod, "MAX_RUNS", 2)
    a = start(srv, mode="stub", preset="c")
    collect(srv, a)
    b = start(srv, mode="stub", preset="c")
    collect(srv, b)
    c = start(srv, mode="stub", preset="c")
    collect(srv, c)
    assert srv.manager.get(a) is None and srv.manager.get(b) and srv.manager.get(c)


def test_runs_are_isolated_from_each_other(srv):
    a = start(srv, mode="stub", preset="b")
    b = start(srv, mode="stub", preset="b")
    ea, _ = collect(srv, a)
    eb, _ = collect(srv, b)
    assert ea[0]["h"] != eb[0]["h"]                       # separate homes, separate chains
    jcall(srv, "POST", f"/api/runs/{a}/approve", {"approver": "APR-01", "pin": "246810"})
    _, sb = collect(srv, b)
    assert sb["phase"] == "awaiting_approval"            # approving A did not touch B


# --- structure -----------------------------------------------------------------------------------

def test_web_package_keeps_the_architecture_boundaries():
    for f in (ROOT / "web").rglob("*.py"):
        assert "set_account_status" not in f.read_text(encoding="utf-8"), f
    for f in (ROOT / "core").rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        assert "shield.web" not in text and "from shield import web" not in text, f


# --- relaxed time limits for slow live models ------------------------------------------------------

def test_relaxing_time_limits_changes_only_the_seconds(tmp_path):
    import copy
    import shutil
    from importlib.resources import files

    import yaml

    from shield.policy.loader import load_policy

    src = Path(str(files("shield.policy").joinpath("policy.yaml")))
    dst = tmp_path / "policy.yaml"
    shutil.copyfile(src, dst)
    runs_mod.relax_time_budgets(dst)
    before, after = yaml.safe_load(src.read_text()), yaml.safe_load(dst.read_text())
    expected = copy.deepcopy(before)
    for b in [expected["supervisor_budget"], expected["global_budget"],
              *[r["budget"] for r in expected["roles"].values()]]:
        b["seconds"] *= runs_mod.TIME_FACTOR
    assert after == expected                               # nothing else moved
    assert after["global_budget"]["seconds"] == 240 * runs_mod.TIME_FACTOR
    assert after["global_budget"]["calls"] == before["global_budget"]["calls"]
    assert after["global_budget"]["tokens"] == before["global_budget"]["tokens"]
    assert after["actions"] == before["actions"] and after["approvers"] == before["approvers"]
    assert load_policy(dst).policy_hash != load_policy(src).policy_hash   # a different policy


def test_relax_option_is_live_only_and_boolean(srv):
    for body in ({"mode": "stub", "relax_time": True}, {"mode": "live", "relax_time": "yes"}):
        st, d = jcall(srv, "POST", "/api/runs", body)
        assert st == 400 and "relax_time" in d["error"] or "relaxed" in d["error"]


def test_live_run_with_the_option_uses_its_own_relaxed_policy_copy(srv, monkeypatch):
    monkeypatch.setattr("shield.runtime.make_provider",
                        lambda kind, *, threshold, behaviour=None, provider=None:
                        StubProvider(behaviour, threshold))
    import yaml
    rid = start(srv, mode="live", relax_time=True)
    _, state = collect(srv, rid)
    assert state["relax_time"] is True
    doc = yaml.safe_load((srv.manager.base / rid / "policy.yaml").read_text())
    assert doc["supervisor_budget"]["seconds"] == 120 * runs_mod.TIME_FACTOR
    plain = start(srv, mode="live")
    collect(srv, plain)
    doc2 = yaml.safe_load((srv.manager.base / plain / "policy.yaml").read_text())
    assert doc2["supervisor_budget"]["seconds"] == 120          # default stays as shipped
    st, meta = jcall(srv, "GET", "/api/meta")
    assert meta["time_factor"] == runs_mod.TIME_FACTOR


# --- why a live call failed ------------------------------------------------------------------------

def test_a_failed_live_call_ends_escalated_and_the_page_can_say_why(srv, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-provider-secret-424242")
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")

    class Down:
        def complete_structured(self, *a, **k):
            raise RuntimeError("503 UNAVAILABLE: high demand (key AIza-provider-secret-424242)")

    monkeypatch.setattr("shield.runtime.make_provider",
                        lambda kind, *, threshold, behaviour=None, provider=None: Down())
    rid = start(srv, mode="live")
    events, state = collect(srv, rid)
    assert state["phase"] == "done" and state["status"] == "ESCALATED"
    assert "503 UNAVAILABLE" in state["provider_error"]
    assert "AIza-provider-secret" not in json.dumps(state) and "[redacted]" in state["provider_error"]
    assert "AIza-provider-secret" not in json.dumps(events)
    assert "ACTION_INTENT" not in types(events)
