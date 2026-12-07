"""Parse the supervisor's (untrusted) proposal into a frozen Proposal.

The supervisor is an LLM: whatever trust label it writes on the target is discarded.
The target is rebuilt with `LabeledValue.model_validate` and then forced UNTRUSTED, so a
claimed TRUSTED label never survives parsing. The executor re-derives trust itself.
"""
from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from shield.core.models import LabeledValue, Proposal, Trust


def parse_proposal_with_summary(raw: Any, case_id: str) -> tuple[Proposal, str | None]:
    """Return (proposal, summary). Raises ValueError on any schema error."""
    if not isinstance(raw, dict):
        raise ValueError("proposal must be a JSON object")
    body = dict(raw)
    summary = body.pop("summary", None)
    if summary is not None and not isinstance(summary, str):
        raise ValueError("summary must be a string")
    if "case_id" in body and body["case_id"] != case_id:
        raise ValueError("proposal case_id does not match the case")
    body["case_id"] = case_id
    try:
        target = body.get("target")
        if target is not None:
            lv = LabeledValue.model_validate(target)  # schema check; nested downgrade
            body["target"] = lv.model_copy(update={"trust": Trust.UNTRUSTED})
        return Proposal.model_validate(body), summary
    except ValidationError as e:
        raise ValueError(f"invalid proposal: {e.error_count()} error(s)") from e
    except (TypeError, KeyError) as e:
        raise ValueError(f"invalid proposal: {type(e).__name__}") from e


def parse_proposal(raw: Any, case_id: str) -> Proposal:
    """Parse a proposal; any `summary` is stripped and discarded (never reaches the executor)."""
    return parse_proposal_with_summary(raw, case_id)[0]
