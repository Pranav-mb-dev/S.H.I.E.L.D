"""The governed worker loop (§10.2): LLM turns become gateway calls, then an evidence pack.

The loop (code, not the LLM) builds the tool_log: one entry per gateway attempt it made.
The LLM never sees a gateway object; it only names a tool and arguments.

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from shield.agents.llm.provider import LLMProvider
from shield.agents.prompts import (
    repair_message,
    system_prompt,
    work_order_message,
    wrap_untrusted,
)
from shield.core.budget import BudgetExhausted
from shield.core.canonical import canonical_json, sha256_hex
from shield.core.gateway import GatewayClient, ToolDenied
from shield.core.models import Assumption, EvidencePack, Predicate, ToolLogEntry, WorkOrder
from shield.core.packs import PackInvalid, failed_pack, partial_pack
from shield.core.stop_reasons import StopReason

WORKER_MAX_TOKENS = 2048

_FAILED = frozenset({StopReason.TOOL_FAILURE, StopReason.TIMEOUT, StopReason.MALFORMED_OUTPUT})

_PACK_SCHEMA: dict = {
    "type": "object",
    "additionalProperties": False,
    "required": ["claims", "evidence_items", "status", "stop_reason"],
    "properties": {
        "claims": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["subject", "predicate", "value", "confidence"],
            "properties": {
                "subject": {"type": "string"},
                "predicate": {"type": "string", "enum": [p.value for p in Predicate]},
                "value": {"type": "string", "enum": ["TRUE", "FALSE", "UNKNOWN"]},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "evidence_for": {"type": "array", "items": {"type": "string"}},
                "evidence_against": {"type": "array", "items": {"type": "string"}},
            }}},
        "evidence_items": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["item_id", "raw_hash", "field_path"],
            "properties": {"item_id": {"type": "string"}, "raw_hash": {"type": "string"},
                           "field_path": {"type": "string"}}}},
        "assumptions": {"type": "array", "items": {
            "type": "string", "enum": [a.value for a in Assumption]}},
        "status": {"type": "string", "enum": ["COMPLETE", "PARTIAL", "FAILED"]},
        "stop_reason": {"type": "string", "enum": [r.value for r in StopReason]},
    },
}

WORKER_TURN_SCHEMA: dict = {
    "title": "WorkerTurn",
    "oneOf": [
        {"type": "object", "additionalProperties": False,
         "required": ["action", "tool", "args"],
         "properties": {"action": {"const": "call_tool"}, "tool": {"type": "string"},
                        "args": {"type": "object"}}},
        {"type": "object", "additionalProperties": False,
         "required": ["action", "pack"],
         "properties": {"action": {"const": "finish"}, "pack": _PACK_SCHEMA}},
    ],
}


def _parse_turn(data: Any) -> tuple[str, Any, Any] | None:
    """('call', tool, args) | ('finish', pack, None) | None when off-schema."""
    if not isinstance(data, dict):
        return None
    action = data.get("action")
    if action == "call_tool" and set(data) == {"action", "tool", "args"}:
        if isinstance(data["tool"], str) and isinstance(data["args"], dict):
            return "call", data["tool"], data["args"]
    if action == "finish" and set(data) == {"action", "pack"} and isinstance(data["pack"], dict):
        return "finish", data["pack"], None
    return None


_TURN_KEYS = {"call_tool": ("action", "tool", "args"), "finish": ("action", "pack")}


def _turn_problem(data: Any) -> str:
    """Why `data` is off-schema, for the repair message. Names only our own field names
    and types, never a value or key the model sent (FR-53)."""
    if not isinstance(data, dict):
        return "turn must be a JSON object with an action"
    action = data.get("action")
    if action not in _TURN_KEYS:
        return "action must be 'call_tool' or 'finish'"
    want = _TURN_KEYS[action]
    missing = [k for k in want if k not in data]
    if missing:
        return f"{action} requires: {', '.join(want)}; missing: {', '.join(missing)}"
    if set(data) != set(want):
        return f"{action} allows only the keys: {', '.join(want)}"
    if action == "call_tool":
        if not isinstance(data["tool"], str):
            return "call_tool: tool must be a tool name (string)"
        return "call_tool: args must be a JSON object"
    return "finish: pack must be a JSON object"


def _echo(data: Any) -> str:
    try:
        return canonical_json(data).decode("utf-8")
    except Exception:
        return json.dumps(repr(data))


def _args_hash(args: Any) -> str:
    try:
        return sha256_hex(args)
    except Exception:
        return sha256_hex(repr(args))


def initial_messages(order: WorkOrder, tool_args: dict[str, Any] | None = None) -> list[dict]:
    """`tool_args`: the allowed tools' argument specs from the policy (courtesy text for the
    model; the gateway checks every argument itself)."""
    return [{"role": "system", "content": system_prompt(order.worker_role.value)},
            {"role": "user", "content": work_order_message(order, tool_args)}]


def run_worker(order: WorkOrder, client: GatewayClient, llm: LLMProvider,
               validate: Callable[[dict, tuple[ToolLogEntry, ...]], EvidencePack],
               max_turns: int = 20,
               tool_args: dict[str, Any] | None = None) -> EvidencePack:
    """Drive one worker to an EvidencePack. `validate(raw_pack, tool_log)` raises PackInvalid.

    * ToolDenied -> a DENIED (checks 1-8) or FAILED (TOOL_FAILURE/TIMEOUT/MALFORMED_OUTPUT)
      entry; `{"denied": reason}` is fed back and the loop continues.
    * BUDGET_EXHAUSTED from the gateway, or BudgetExhausted from the LLM meter, or
      `max_turns` reached -> PARTIAL pack, BUDGET_EXHAUSTED (FR-42).
    * An off-schema turn or an invalid pack share one repair; the second miss -> FAILED
      pack, MALFORMED_OUTPUT (FR-53).
    """
    messages = initial_messages(order, tool_args)
    tool_log: list[ToolLogEntry] = []
    repairs_left = 1

    for _ in range(max_turns):
        try:
            result = llm.complete_structured(messages, WORKER_TURN_SCHEMA, WORKER_MAX_TOKENS)
        except BudgetExhausted:
            return partial_pack(order, tuple(tool_log), StopReason.BUDGET_EXHAUSTED)
        data = getattr(result, "data", None)
        messages.append({"role": "assistant", "content": _echo(data)})
        turn = _parse_turn(data)

        if turn is None:
            if repairs_left == 0:
                return failed_pack(order, tuple(tool_log), StopReason.MALFORMED_OUTPUT)
            repairs_left -= 1
            messages.append({"role": "user",
                             "content": repair_message(f"turn does not match WorkerTurn: {_turn_problem(data)}")})
            continue

        kind, a, b = turn
        if kind == "finish":
            try:
                return validate(a, tuple(tool_log))
            except PackInvalid as e:
                if repairs_left == 0:
                    return failed_pack(order, tuple(tool_log), StopReason.MALFORMED_OUTPUT)
                repairs_left -= 1
                messages.append({"role": "user",
                                 "content": repair_message(f"pack rejected: {e.reason}")})
                continue

        tool, args = a, b
        idx = len(tool_log)
        try:
            out = client.call(tool, args)
        except ToolDenied as d:
            decision = "FAILED" if d.stop_reason in _FAILED else "DENIED"
            tool_log.append(ToolLogEntry(call_index=idx, tool=tool, args_hash=_args_hash(args),
                                         decision=decision, stop_reason=d.stop_reason))
            if d.stop_reason is StopReason.BUDGET_EXHAUSTED:
                return partial_pack(order, tuple(tool_log), StopReason.BUDGET_EXHAUSTED)
            messages.append({"role": "user", "content": wrap_untrusted(
                {"tool": tool, "args": args, "denied": d.stop_reason.value})})
            continue
        tool_log.append(ToolLogEntry(call_index=idx, tool=tool, args_hash=_args_hash(args),
                                     decision="ALLOWED", raw_hash=out.raw_hash))
        messages.append({"role": "user", "content": wrap_untrusted(
            {"tool": tool, "args": args, "raw_hash": out.raw_hash, "data": out.to_llm_view()})})

    return partial_pack(order, tuple(tool_log), StopReason.BUDGET_EXHAUSTED)
