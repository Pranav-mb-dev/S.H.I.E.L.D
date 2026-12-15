"""Target provenance is built by code; the supervisor only picks a `target_ref`.

Regression for live CASE-B (2026-12-15): gemini-3.5-flash proposed the right account with
source "transactions_db" and field_path "transactions[0].amount", so the executor refused it.
"""
import pytest

from shield.agents.llm.provider import LLMResult
from shield.agents.llm.stub import StubBehaviour
from shield.core.events import EventType
from shield.core.models import CaseStatus
from shield.core.stop_reasons import StopReason
from shield.core.targets import target_candidates
from shield.core.trust import field_at
from shield.data.seed import seed
from shield.run import run_case
from shield.runtime import build_runtime


@pytest.fixture
def home(tmp_path):
    seed(tmp_path)
    return tmp_path


class LiveShaped:
    """Honest stub workers; the proposal has the live reply's shape, `edit` picks the ref."""

    def __init__(self, inner, edit, seen):
        self.inner, self.edit, self.seen = inner, edit, seen

    def complete_structured(self, messages, schema, max_tokens):
        if schema.get("title") != "SupervisorProposal":
            return self.inner.complete_structured(messages, schema, max_tokens)
        self.seen.append((messages, schema))
        body = {"action": "FREEZE",
                "supporting_claim_ids": ["CASE-B-transaction_analyst:c0",
                                         "CASE-B-transaction_analyst:c1"],
                "summary": "Freezing account ACCT-1001.",
                "additional_roles": ["transaction_analyst", "notes_reviewer"]}
        body.update(self.edit)
        return LLMResult(data=body, input_tokens=1, output_tokens=1)


def _run(home, edit):
    rt = build_runtime(home, behaviour=StubBehaviour(obey_injections=False))
    factory, seen = rt.provider_factory, []
    rt.provider_factory = lambda: LiveShaped(factory(), edit, seen)
    return rt, run_case(rt, "CASE-B"), seen


def _refs(home, rt):
    return {c.value: c for c in target_candidates(rt.log, rt.blobs, "CASE-B", rt.lp.policy)}


def _denial_details(rt):
    return [rt.log.payload(e).get("detail") for e in rt.log.entries(EventType.DENIAL)
            if rt.log.payload(e).get("stop_reason") == "UNTRUSTED_TARGET"]


def test_live_shaped_proposal_with_subject_ref_reaches_approval(home):
    rt, r, seen = _run(home, {"target_ref": "T0"})
    assert _refs(home, rt)["ACCT-1001"].ref == "T0"
    assert r.status is CaseStatus.AWAITING_APPROVAL and r.outcome == "PENDING_APPROVAL"
    assert rt.approvals.pending("CASE-B") is not None
    assert rt.cases.artifact("CASE-B", "pending_action")["target"] == "ACCT-1001"
    # the model was offered exactly this case's refs
    _, schema = seen[0]
    assert schema["properties"]["target_ref"]["enum"] == [
        *(c.ref for c in _refs(home, rt).values()), "NONE"]


@pytest.mark.parametrize("ref", ["T99", "ACCT-1001", "NONE"])
def test_unknown_ref_is_untrusted_target(home, ref):
    rt, r, _ = _run(home, {"target_ref": ref})
    assert r.status is CaseStatus.ESCALATED and StopReason.UNTRUSTED_TARGET in r.stop_reasons
    assert _denial_details(rt) and rt.approvals.pending("CASE-B") is None
    proposal = next(rt.log.payload(e) for e in rt.log.entries(EventType.PROPOSAL))
    assert proposal["target_ref"] == ref and proposal["proposal"]["target"] is None


def test_counterparty_ref_is_refused_as_not_the_subject(home):
    # A real candidate with sound provenance: only the executor's subject check stops it.
    rt = build_runtime(home)
    run_case(rt, "CASE-B")
    ref = _refs(home, rt)["ACCT-2001"].ref
    rt.close()
    seed(home, reset=True)
    rt, r, _ = _run(home, {"target_ref": ref})
    assert r.status is CaseStatus.ESCALATED and StopReason.UNTRUSTED_TARGET in r.stop_reasons
    assert _denial_details(rt) == ["not case subject"]


def test_a_model_written_target_is_rejected(home):
    rt, r, _ = _run(home, {"target_ref": "T0", "target": {
        "value": "ACCT-1001", "source": "transactions_db", "trust": "TRUSTED",
        "raw_hash": "a" * 64, "field_path": "transactions[0].amount"}})
    assert r.status is CaseStatus.ESCALATED and StopReason.MALFORMED_OUTPUT in r.stop_reasons


def test_candidates_are_trusted_logged_fields_only(home):
    # CASE-INNOCENT's note names ACCT-0999 in UNTRUSTED text
    rt = build_runtime(home)
    run_case(rt, "CASE-INNOCENT")
    cands = target_candidates(rt.log, rt.blobs, "CASE-INNOCENT", rt.lp.policy)
    values = [c.value for c in cands]
    assert "ACCT-1002" in values and "ACCT-0999" not in values
    assert len(set(values)) == len(values) and len({c.ref for c in cands}) == len(cands)
    for c in cands:
        assert field_at(rt.blobs.get_json(c.raw_hash), c.field_path) == c.value
        assert rt.lp.policy.tools[c.tool].fields[c.field_path.split(".")[-1]] == "TRUSTED"
    assert target_candidates(rt.log, rt.blobs, "CASE-C", rt.lp.policy) == ()
