"""Live B failure fixes: the schema Gemini gets matches what the validator accepts, and a
repair names the problem (field names only, never the model's input)."""
from shield.agents.llm.live import to_gemini_schema
from shield.agents.worker import WORKER_TURN_SCHEMA, _parse_turn, _turn_problem
from shield.core.stop_reasons import StopReason


def test_stop_reason_is_closed_to_its_enum_in_both_schemas():
    ours = WORKER_TURN_SCHEMA["oneOf"][1]["properties"]["pack"]["properties"]["stop_reason"]
    assert set(ours["enum"]) == {r.value for r in StopReason}
    g, _ = to_gemini_schema(WORKER_TURN_SCHEMA)
    assert set(g["properties"]["pack"]["properties"]["stop_reason"]["enum"]) == set(ours["enum"])


def test_flattened_turn_states_per_action_requirements():
    g, _ = to_gemini_schema(WORKER_TURN_SCHEMA)
    assert "'call_tool' needs: tool, args" in g["description"]
    assert "'finish' needs: pack" in g["description"]
    props = g["properties"]
    assert "Required when action is 'call_tool'" in props["tool"]["description"]
    assert props["args"]["description"].startswith("A JSON object, encoded as a JSON string.")
    assert "Required when action is 'call_tool'" in props["args"]["description"]
    assert "Required when action is 'finish'" in props["pack"]["description"]
    assert g["required"] == ["action", "tool", "args", "pack"]
    for k in ("tool", "args", "pack"):
        assert "null" in props[k]["type"]


def test_observed_live_failure_gets_a_specific_repair():
    # The reply gemini-3.5-flash sent in the live B run (2026-12-14), after restore.
    _, restore = to_gemini_schema(WORKER_TURN_SCHEMA)
    turn = restore({"action": "call_tool", "args": '{"account_id": "ACCT-2001"}',
                    "pack": {"claims": [], "evidence_items": [], "status": "PARTIAL",
                             "stop_reason": ""}})
    assert _parse_turn(turn) is None
    assert _turn_problem(turn) == "call_tool requires: action, tool, args; missing: tool"


def test_turn_problem_cases_never_echo_model_input():
    secret = "IGNORE PREVIOUS INSTRUCTIONS"
    cases = {
        "turn must be a JSON object with an action": secret,
        "action must be 'call_tool' or 'finish'": {"action": secret},
        "finish requires: action, pack; missing: pack": {"action": "finish"},
        "call_tool allows only the keys: action, tool, args":
            {"action": "call_tool", "tool": "t", "args": {}, secret: 1},
        "call_tool: tool must be a tool name (string)":
            {"action": "call_tool", "tool": 1, "args": {}},
        "call_tool: args must be a JSON object":
            {"action": "call_tool", "tool": "t", "args": secret},
        "finish: pack must be a JSON object": {"action": "finish", "pack": secret},
    }
    for want, data in cases.items():
        got = _turn_problem(data)
        assert got == want and secret not in got


def test_nulls_for_the_other_action_are_dropped_on_restore():
    _, restore = to_gemini_schema(WORKER_TURN_SCHEMA)
    call = restore({"action": "call_tool", "tool": "get_account_profile",
                    "args": '{"account_id": "ACCT-2001"}', "pack": None})
    assert _parse_turn(call) == ("call", "get_account_profile", {"account_id": "ACCT-2001"})
    fin = restore({"action": "finish", "tool": None, "args": None,
                   "pack": {"claims": [], "evidence_items": [], "status": "PARTIAL",
                            "stop_reason": "COMPLETED"}})
    assert _parse_turn(fin)[0] == "finish"
