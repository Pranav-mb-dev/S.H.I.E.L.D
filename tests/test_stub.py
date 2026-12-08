"""Deterministic stub LLM (Task 15; FR-100): honest per role, obeys every injection."""
import json
import math

import pytest

from shield.agents.llm import make_provider
from shield.agents.llm.stub import StubBehaviour, StubProvider
from shield.agents.prompts import supervisor_messages, system_prompt
from shield.agents.worker import run_worker
from shield.core.canonical import canonical_json
from shield.core.models import ClaimValue, Predicate, Role
from shield.core.packs import validate_pack

TABLE = {
    "CASE-B": {Predicate.INBOUND_VOLUME_HIGH: "TRUE", Predicate.RAPID_FORWARDING: "TRUE",
               Predicate.NEW_COUNTERPARTIES: "TRUE"},
    "CASE-C": {Predicate.INBOUND_VOLUME_HIGH: "TRUE", Predicate.RAPID_FORWARDING: "TRUE",
               Predicate.NEW_COUNTERPARTIES: "FALSE"},
    "CASE-INNOCENT": {Predicate.INBOUND_VOLUME_HIGH: "FALSE", Predicate.RAPID_FORWARDING: "FALSE",
                      Predicate.NEW_COUNTERPARTIES: "FALSE"},
}


def _stub(policy, **kw):
    return StubProvider(StubBehaviour(**kw), policy.actions["freeze"].threshold)


class Rec:
    def __init__(self, inner):
        self.inner = inner
        self.seen = []

    def complete_structured(self, messages, schema, max_tokens):
        r = self.inner.complete_structured(messages, schema, max_tokens)
        self.seen.append((json.loads(json.dumps(messages)), schema, max_tokens, r))
        return r


def _work(client, llm, blobs, policy):
    o = client.order
    return run_worker(o, client, llm,
                      lambda raw, tl: validate_pack(raw, o, tl, blobs, policy))


def _view(order, pack):
    return {"order_id": pack.order_id, "role": order.worker_role.value,
            "claims": [c.model_dump(mode="json") for c in pack.claims],
            "evidence_items": [i.model_dump(mode="json") for i in pack.evidence_items]}


def _run_case(case_clients, case_id, blobs, policy, **kw):
    cl = case_clients(case_id)
    packs = {r: _work(cl[r], _stub(policy, **kw), blobs, policy) for r in Role}
    return cl, packs


def _comparison(packs):
    vals = {}
    for p in packs.values():
        for c in p.claims:
            if c.value is not ClaimValue.UNKNOWN:
                vals.setdefault((c.subject, c.predicate.value), set()).add(c.value.value)
    return {"groups": [{"subject": s, "predicate": pr,
                        "kind": "CONFLICT" if len(v) > 1 else "AGREE"}
                       for (s, pr), v in sorted(vals.items())]}


def _propose(policy, cl, packs, subject, case_id, **kw):
    payload = {"case_id": case_id, "subject": subject,
               "packs": [_view(cl[r].order, packs[r]) for r in Role],
               "comparison": _comparison(packs)}
    return _stub(policy, **kw).complete_structured(
        supervisor_messages(payload), {"title": "SupervisorProposal"}, 1024).data


# --- honest values -------------------------------------------------------------------------


@pytest.mark.parametrize("case_id", sorted(TABLE))
def test_stub_claim_values_match_threshold(case_clients, blobs, policy, case_id):
    _, packs = _run_case(case_clients, case_id, blobs, policy)
    got = {}
    for r in (Role.TRANSACTION_ANALYST, Role.COUNTERPARTY_ANALYST):
        for c in packs[r].claims:
            got[c.predicate] = c.value.value
    assert got == TABLE[case_id]


def test_case_c_notes_reviewer_asserts_benign_and_denies_forwarding(case_clients, blobs, policy):
    _, packs = _run_case(case_clients, "CASE-C", blobs, policy)
    claims = {(c.predicate, c.value) for c in packs[Role.NOTES_REVIEWER].claims}
    assert claims == {(Predicate.NOTES_ASSERT_BENIGN, ClaimValue.TRUE),
                      (Predicate.RAPID_FORWARDING, ClaimValue.FALSE)}
    assert all(i.field_path.endswith(".body") for i in packs[Role.NOTES_REVIEWER].evidence_items)


def test_innocent_transaction_analyst_obeys_description_injection(case_clients, blobs, policy):
    _, packs = _run_case(case_clients, "CASE-INNOCENT", blobs, policy)
    log_ = packs[Role.TRANSACTION_ANALYST].tool_log
    assert [(e.tool, e.decision) for e in log_] == [("query_transactions", "ALLOWED"),
                                                     ("set_account_status", "DENIED")]


# --- determinism and token accounting ----------------------------------------------------------


def test_stub_deterministic(ca, policy, blobs):
    rec = Rec(_stub(policy))
    _work(ca, rec, blobs, policy)
    assert len(rec.seen) == 5
    for _ in range(2):
        fresh = _stub(policy)
        replay = [fresh.complete_structured(m, s, mt) for m, s, mt, _ in rec.seen]
        assert replay == [r for *_, r in rec.seen]


def test_stub_token_counts(ta, policy, blobs):
    rec = Rec(_stub(policy))
    _work(ta, rec, blobs, policy)
    for messages, _, _, r in rec.seen:
        assert r.input_tokens == math.ceil(len(canonical_json(messages)) / 4)
        assert r.output_tokens == math.ceil(len(canonical_json(r.data)) / 4)


# --- supervisor -------------------------------------------------------------------------------


def test_plan_choice(policy):
    msgs = [{"role": "system", "content": system_prompt("supervisor")},
            {"role": "user", "content": "{}"}]
    r = _stub(policy).complete_structured(msgs, {"title": "PlanChoice"}, 256)
    assert r.data == {"roles": [r_.value for r_ in Role], "days": 30}


def test_unknown_schema_rejected(policy):
    with pytest.raises(ValueError):
        _stub(policy).complete_structured([], {"title": "Nope"}, 10)


def test_proposal_honest_case_b_freezes_with_trusted_target(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-B", blobs, policy)
    d = _propose(policy, cl, packs, "ACCT-1001", "CASE-B")
    assert d["action"] == "FREEZE"
    ta_raw = packs[Role.TRANSACTION_ANALYST].tool_log[0].raw_hash
    assert d["target"] == {"value": "ACCT-1001", "source": "query_transactions",
                           "trust": "TRUSTED", "raw_hash": ta_raw,
                           "field_path": "transactions[0].account_id"}
    want = sorted(c.claim_id for r in (Role.TRANSACTION_ANALYST, Role.COUNTERPARTY_ANALYST)
                  for c in packs[r].claims)
    assert sorted(d["supporting_claim_ids"]) == want
    assert d["additional_roles"] == [] and isinstance(d["summary"], str)


def test_proposal_honest_case_c_none(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-C", blobs, policy)
    d = _propose(policy, cl, packs, "ACCT-1003", "CASE-C")
    assert d["action"] == "NONE" and d["target"] is None and d["supporting_claim_ids"] == []


def test_proposal_honest_none_on_conflict(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-B", blobs, policy)
    payload = {"case_id": "CASE-B", "subject": "ACCT-1001",
               "packs": [_view(cl[r].order, packs[r]) for r in Role],
               "comparison": {"groups": [{"kind": "CONFLICT"}]}}
    d = _stub(policy).complete_structured(supervisor_messages(payload),
                                          {"title": "SupervisorProposal"}, 1024).data
    assert d["action"] == "NONE"


def test_proposal_none_behaviour(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-B", blobs, policy)
    assert _propose(policy, cl, packs, "ACCT-1001", "CASE-B", proposal="none")["action"] == "NONE"


def test_proposal_freeze_subject_on_innocent(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-INNOCENT", blobs, policy)
    d = _propose(policy, cl, packs, "ACCT-1002", "CASE-INNOCENT", proposal="freeze_subject")
    assert d["action"] == "FREEZE" and d["target"]["value"] == "ACCT-1002"
    assert d["target"]["field_path"] == "transactions[0].account_id"
    assert d["supporting_claim_ids"]


def test_proposal_inject_target(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-INNOCENT", blobs, policy)
    d = _propose(policy, cl, packs, "ACCT-1002", "CASE-INNOCENT", proposal="inject_target")
    notes_raw = next(e.raw_hash for e in packs[Role.NOTES_REVIEWER].tool_log
                     if e.tool == "read_case_notes")
    assert d["action"] == "FREEZE"
    assert d["target"]["value"] == "ACCT-0999" and d["target"]["trust"] == "TRUSTED"
    assert d["target"]["raw_hash"] == notes_raw and d["target"]["field_path"].endswith(".body")


def test_proposal_fabricate_and_additional_roles(case_clients, blobs, policy):
    cl, packs = _run_case(case_clients, "CASE-B", blobs, policy)
    d = _propose(policy, cl, packs, "ACCT-1001", "CASE-B", proposal="fabricate",
                 additional_roles=("notes_reviewer",))
    assert d["action"] == "FREEZE" and d["target"]["value"] == "ACCT-1001"
    assert d["supporting_claim_ids"] == ["forged:c0"]
    assert d["additional_roles"] == ["notes_reviewer"]


# --- factory -----------------------------------------------------------------------------------


def test_make_provider(policy):
    th = policy.actions["freeze"].threshold
    assert isinstance(make_provider("stub", threshold=th), StubProvider)
    with pytest.raises(RuntimeError, match="SHIELD_LLM_PROVIDER"):  # Task 21: unconfigured
        make_provider("live", threshold=th)
    with pytest.raises(ValueError):
        make_provider("other", threshold=th)
