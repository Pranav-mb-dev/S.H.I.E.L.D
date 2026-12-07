from shield.core.canonical import canonical_json
from shield.core.compare import compare
from shield.core.models import (
    Claim,
    ClaimValue,
    EvidenceItem,
    EvidencePack,
    PackStatus,
    Predicate,
    Trust,
)
from shield.core.stop_reasons import StopReason


def ev(i, trust=Trust.TRUSTED):
    return EvidenceItem(item_id=i, source_system="s", source_tool="t", raw_hash="h", field_path="f", trust=trust)


def claim(cid, value, conf=0.9, untrusted=False, subject="ACCT-0001", pred=Predicate.RAPID_FORWARDING, ev_for=("e1",)):
    return Claim(
        claim_id=cid, subject=subject, predicate=pred, value=value, confidence=conf,
        evidence_for=ev_for, evidence_against=(), untrusted_only=untrusted,
    )


def pack(oid, claims, items=("e1",)):
    return EvidencePack(
        order_id=oid, claims=tuple(claims), evidence_items=tuple(ev(i) for i in items),
        assumptions=(), tool_log=(), status=PackStatus.COMPLETE,
        stop_reason=StopReason.COMPLETED, missing=(),
    )


def test_case_c_conflict():
    r = compare([
        pack("W2", [claim("c2", ClaimValue.FALSE, untrusted=True)]),
        pack("W1", [claim("c1", ClaimValue.TRUE)]),
    ])
    assert len(r.conflicts) == 1
    g = r.conflicts[0]
    assert [s.value for s in g.sides] == [ClaimValue.TRUE, ClaimValue.FALSE]
    assert tuple(s.claims[0].untrusted_only for s in g.sides) == (False, True)
    assert g.sides[0].claims[0].evidence[0].item_id == "e1"


def test_agree_and_single():
    r = compare([
        pack("W1", [claim("a", ClaimValue.TRUE)]),
        pack("W2", [claim("b", ClaimValue.TRUE)]),
        pack("W3", [claim("c", ClaimValue.TRUE), claim("d", ClaimValue.TRUE, pred=Predicate.NEW_COUNTERPARTIES)]),
    ])
    kinds = {g.predicate: g.kind for g in r.groups}
    assert kinds == {"NEW_COUNTERPARTIES": "SINGLE", "RAPID_FORWARDING": "AGREE"}
    assert not r.conflicts


def test_unknown_does_not_conflict():
    r = compare([pack("W1", [claim("a", ClaimValue.TRUE)]), pack("W2", [claim("b", ClaimValue.UNKNOWN)])])
    assert r.groups[0].kind == "AGREE"


def test_no_winner_or_average_keys():
    r = compare([pack("W1", [claim("a", ClaimValue.TRUE)]), pack("W2", [claim("b", ClaimValue.FALSE)])])
    blob = canonical_json(r.model_dump(mode="json")).decode() + canonical_json(r.to_dicts()).decode()
    for k in ("winner", "average", "confidence_mean"):
        assert k not in blob
    assert set(r.to_dicts()[0]) == {"subject", "predicate", "kind", "sides"}
