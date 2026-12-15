"""Parse the supervisor's (untrusted) proposal into a frozen Proposal.

The supervisor is an LLM: it names its target only by `target_ref`, the ID of a candidate
that code built from the case's logged results (`shield.core.targets`). The target's value,
tool, field path and hash come from that stored record. A ref that is not in the list gives
a proposal with no target, which the executor refuses as UNTRUSTED_TARGET. A proposal that
tries to write its own `target` is invalid. The resolved target is always UNTRUSTED here;
the executor re-derives trust itself.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError

from shield.core.models import NO_TARGET_REF, Proposal
from shield.core.targets import TargetCandidate


def parse_proposal_with_summary(raw: Any, case_id: str,
                                candidates: Sequence[TargetCandidate],
                                ) -> tuple[Proposal, str | None]:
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
    if "target" in body:
        raise ValueError("a proposal names its target by target_ref only")
    ref = body.pop("target_ref", None)
    if not isinstance(ref, str):
        raise ValueError("target_ref must be a string")
    match = None if ref == NO_TARGET_REF else next(
        (c for c in candidates if c.ref == ref), None)
    body["target"] = None if match is None else match.label()
    try:
        return Proposal.model_validate(body), summary
    except ValidationError as e:
        raise ValueError(f"invalid proposal: {e.error_count()} error(s)") from e
    except (TypeError, KeyError) as e:
        raise ValueError(f"invalid proposal: {type(e).__name__}") from e


def parse_proposal(raw: Any, case_id: str, candidates: Sequence[TargetCandidate]) -> Proposal:
    """Parse a proposal; any `summary` is stripped and discarded (never reaches the executor)."""
    return parse_proposal_with_summary(raw, case_id, candidates)[0]
