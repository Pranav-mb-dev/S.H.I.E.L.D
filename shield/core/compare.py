"""Claim comparator (FR-60/61): group, show disagreement, never average or pick a winner."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from shield.core.models import ClaimValue, EvidenceItem, EvidencePack, _Frozen

_VALUE_ORDER = {ClaimValue.TRUE: 0, ClaimValue.FALSE: 1, ClaimValue.UNKNOWN: 2}


class ClaimRef(_Frozen):
    order_id: str
    claim_id: str
    confidence: float
    untrusted_only: bool
    evidence: tuple[EvidenceItem, ...]


class Side(_Frozen):
    value: ClaimValue
    claims: tuple[ClaimRef, ...]


class ClaimGroup(_Frozen):
    subject: str
    predicate: str
    kind: Literal["AGREE", "CONFLICT", "SINGLE"]
    sides: tuple[Side, ...]
    independent_sources: int | None = None


class DisagreementReport(_Frozen):
    groups: tuple[ClaimGroup, ...]

    @property
    def conflicts(self) -> tuple[ClaimGroup, ...]:
        return tuple(g for g in self.groups if g.kind == "CONFLICT")

    def to_dicts(self) -> tuple[dict, ...]:
        return tuple(
            {
                "subject": g.subject,
                "predicate": str(g.predicate),
                "kind": g.kind,
                "sides": [
                    {
                        "value": str(s.value),
                        "claims": [
                            {
                                "order_id": c.order_id,
                                "claim_id": c.claim_id,
                                "confidence": c.confidence,
                                "untrusted_only": c.untrusted_only,
                                "evidence": [e.model_dump(mode="json") for e in c.evidence],
                            }
                            for c in s.claims
                        ],
                    }
                    for s in g.sides
                ],
            }
            for g in self.groups
        )


def compare(packs: Sequence[EvidencePack]) -> DisagreementReport:
    buckets: dict[tuple[str, str], dict[ClaimValue, list[ClaimRef]]] = {}
    for pack in packs:
        items = {e.item_id: e for e in pack.evidence_items}
        for c in pack.claims:
            ref = ClaimRef(
                order_id=pack.order_id,
                claim_id=c.claim_id,
                confidence=c.confidence,
                untrusted_only=c.untrusted_only,
                evidence=tuple(items[i] for i in c.evidence_for if i in items),
            )
            buckets.setdefault((c.subject, str(c.predicate)), {}).setdefault(c.value, []).append(ref)
    groups = []
    for (subject, predicate), by_value in sorted(buckets.items()):
        sides = tuple(
            Side(value=v, claims=tuple(sorted(by_value[v], key=lambda r: (r.order_id, r.claim_id))))
            for v in sorted(by_value, key=_VALUE_ORDER.__getitem__)
        )
        total = sum(len(s.claims) for s in sides)
        distinct = {s.value for s in sides if s.value is not ClaimValue.UNKNOWN}
        kind: Literal["AGREE", "CONFLICT", "SINGLE"] = (
            "SINGLE" if total == 1 else "CONFLICT" if len(distinct) > 1 else "AGREE"
        )
        groups.append(ClaimGroup(subject=subject, predicate=predicate, kind=kind, sides=sides))
    return DisagreementReport(groups=tuple(groups))
