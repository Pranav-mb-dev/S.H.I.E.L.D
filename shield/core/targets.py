"""Trusted target candidates: code builds the target's provenance, not the model.

Like evidence packs, where code resolves what a worker cites, the supervisor never writes
a target's value, tool, field path or hash. Code lists every account named in a TRUSTED
field of this case's logged gateway results, gives each a reference ID, and the model only
picks an ID (`target_ref`). `shield.core.proposals` resolves the ID back to the record.

A candidate is not an approved target: the list also holds counterparties, and the
executor still re-checks provenance, trust and the case subject on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.events import EventType
from shield.core.idempotency import canonical_target
from shield.core.models import LabeledValue, Trust
from shield.core.trust import label_output
from shield.policy.loader import Policy

_ACCOUNT = re.compile(r"ACCT-\d{4}")


@dataclass(frozen=True)
class TargetCandidate:
    ref: str
    value: str
    tool: str
    field_path: str
    raw_hash: str

    def view(self) -> dict[str, str]:
        """What the supervisor sees (the hash is of no use to it)."""
        return {"ref": self.ref, "value": self.value, "tool": self.tool,
                "field_path": self.field_path}

    def label(self) -> LabeledValue:
        """The stored record as a target. UNTRUSTED: the executor re-derives trust."""
        return LabeledValue(value=self.value, source=self.tool, trust=Trust.UNTRUSTED,
                            raw_hash=self.raw_hash, field_path=self.field_path)


def target_candidates(log: AuditLog, blobs: BlobStore, case_id: str,
                      policy: Policy) -> tuple[TargetCandidate, ...]:
    """One candidate per account, from its first TRUSTED appearance in log order
    (BlobMissing/BlobCorrupt propagate)."""
    found: dict[str, TargetCandidate] = {}
    for e in log.entries(EventType.TOOL_RESULT):
        p = log.payload(e)
        if not isinstance(p, dict) or p.get("case_id") != case_id:
            continue
        tool, raw_hash = p["tool"], p["raw_hash"]
        for v in label_output(tool, blobs.get_json(raw_hash), policy, raw_hash).values:
            if (v.trust is not Trust.TRUSTED or not isinstance(v.value, str)
                    or v.field_path is None or not _ACCOUNT.fullmatch(v.value)):
                continue
            key = canonical_target(v.value)
            if key not in found:
                found[key] = TargetCandidate(f"T{len(found)}", v.value, tool, v.field_path,
                                             raw_hash)
    return tuple(found.values())
