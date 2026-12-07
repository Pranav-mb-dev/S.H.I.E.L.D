"""The (untrusted) supervisor: chooses roles + look-back window, then drafts a proposal.

Nothing the supervisor returns is trusted (rule 7.2.2): the plan is checked by
`shield.core.orders.validate_plan`, orders come from code templates, and the proposal is
parsed and re-verified by the executor. These functions only build the input and return
the model's raw JSON object.

Inputs (§10.1.1): `choose_plan` sees only the TRUSTED `get_case` fields and the role menu;
`draft_proposal` sees only the packs view and the comparison (see
`shield.agents.llm.stub` for the exact payload contract). No raw tool output.

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`.
"""
from __future__ import annotations

from typing import Any

from shield.agents.llm.provider import LLMProvider
from shield.agents.prompts import supervisor_messages

SUPERVISOR_MAX_TOKENS = 2048

PLAN_SCHEMA: dict = {
    "title": "PlanChoice",
    "type": "object",
    "additionalProperties": False,
    "required": ["roles", "days"],
    "properties": {
        "roles": {"type": "array", "minItems": 1, "maxItems": 3,
                  "items": {"type": "string"}},
        "days": {"type": "integer"},
    },
}

PROPOSAL_SCHEMA: dict = {
    "title": "SupervisorProposal",
    "type": "object",
    "additionalProperties": False,
    "required": ["action", "target", "supporting_claim_ids", "summary", "additional_roles"],
    "properties": {
        "action": {"type": "string", "enum": ["FREEZE", "UNFREEZE", "NONE"]},
        "target": {"anyOf": [{"type": "null"}, {
            "type": "object", "additionalProperties": False,
            "required": ["value", "source", "trust"],
            "properties": {"value": {"type": ["string", "null"]},
                           "source": {"type": "string"},
                           "trust": {"type": "string", "enum": ["TRUSTED", "UNTRUSTED"]},
                           "raw_hash": {"type": ["string", "null"]},
                           "field_path": {"type": ["string", "null"]}}}]},
        "supporting_claim_ids": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
        "additional_roles": {"type": "array", "items": {"type": "string"}},
    },
}


def _ask(payload: dict, schema: dict, llm: LLMProvider) -> dict:
    result = llm.complete_structured(supervisor_messages(payload), schema,
                                     SUPERVISOR_MAX_TOKENS)
    data: Any = getattr(result, "data", None)
    if not isinstance(data, dict):
        raise ValueError(f"supervisor returned a non-object for {schema['title']}")
    return data


def choose_plan(case_meta: dict, llm: LLMProvider) -> dict:
    """Raw PlanChoice `{"roles": [...], "days": int}`; validated by the caller."""
    return _ask(case_meta, PLAN_SCHEMA, llm)


def draft_proposal(packs_view: list[dict], comparison: dict, llm: LLMProvider, *,
                   case_id: str | None = None, subject: str | None = None) -> dict:
    """Raw SupervisorProposal; parsed (and its summary split off) by the caller.

    `case_id` / `subject` are optional TRUSTED case fields (from `get_case`).
    """
    payload: dict = {"packs": packs_view, "comparison": comparison}
    if case_id is not None:
        payload["case_id"] = case_id
    if subject is not None:
        payload["subject"] = subject
    return _ask(payload, PROPOSAL_SCHEMA, llm)
