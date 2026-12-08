"""Evidence pack validation: turn a worker's raw draft into a code-verified EvidencePack.

The worker (an untrusted LLM) supplies only enums, numbers and references (FR-54).
Code checks every reference against what this order actually fetched through the
gateway (its tool_log), recomputes trust from policy for the stored value, assigns
claim ids, and computes status and the missing list (FR-55, FR-56, PRD §10.5).
"""
from __future__ import annotations

import re
from typing import Annotated, Any

from pydantic import Field, ValidationError

from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.canonical import sha256_hex
from shield.core.events import EventType
from shield.core.models import (
    Assumption,
    Claim,
    ClaimValue,
    EvidenceItem,
    EvidencePack,
    PackStatus,
    Predicate,
    ToolLogEntry,
    Trust,
    WorkOrder,
    _Frozen,
)
from shield.core.stop_reasons import StopReason
from shield.core.threshold import PROFILE_TOOL, TXN_TOOL
from shield.core.trust import field_at, trusted_view, verify_label
from shield.policy.loader import Policy

# References are short identifiers only, so no free text can be smuggled through them.
_ITEM_ID = r"^[A-Za-z0-9_-]{1,32}$"
_HASH = r"^[0-9a-f]{64}$"
_FIELD_PATH = r"^[A-Za-z0-9_]+(\[\d+\])*(\.[A-Za-z0-9_]+(\[\d+\])*)*$"
_ItemRef = Annotated[str, Field(pattern=_ITEM_ID)]


class PackInvalid(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class DraftClaim(_Frozen):
    subject: str = Field(pattern=r"^ACCT-\d{4}$")
    predicate: Predicate
    value: ClaimValue
    confidence: float = Field(ge=0, le=1)
    evidence_for: tuple[_ItemRef, ...] = ()
    evidence_against: tuple[_ItemRef, ...] = ()


class DraftItem(_Frozen):
    item_id: _ItemRef
    raw_hash: str = Field(pattern=_HASH)
    field_path: str = Field(pattern=_FIELD_PATH, max_length=128)


class PackDraft(_Frozen):
    claims: tuple[DraftClaim, ...]
    evidence_items: tuple[DraftItem, ...]
    assumptions: tuple[Assumption, ...] = ()
    status: PackStatus
    stop_reason: StopReason


def _allowed_tool_for(raw_hash: str, tool_log: tuple[ToolLogEntry, ...]) -> str | None:
    for e in tool_log:
        if e.decision == "ALLOWED" and e.raw_hash == raw_hash:
            return e.tool
    return None


def _verify_item(d: DraftItem, new_id: str, tool_log: tuple[ToolLogEntry, ...], blobs: BlobStore,
                 policy: Policy) -> EvidenceItem:
    tool = _allowed_tool_for(d.raw_hash, tool_log)
    if tool is None:
        raise PackInvalid(f"item {new_id}: raw_hash not fetched by this order")
    tp = policy.tools.get(tool)
    if tp is None:
        raise PackInvalid(f"item {new_id}: tool {tool} not in policy")
    try:
        value = field_at(blobs.get_json(d.raw_hash), d.field_path)
    except KeyError as e:  # BlobMissing is a KeyError too
        raise PackInvalid(f"item {new_id}: field_path or blob not found") from e
    except Exception as e:
        raise PackInvalid(f"item {new_id}: stored output unreadable") from e
    if isinstance(value, (dict, list, tuple)):
        raise PackInvalid(f"item {new_id}: field_path does not resolve to a scalar")
    trust = verify_label(value, d.raw_hash, d.field_path, tool, blobs, policy)
    return EvidenceItem(
        item_id=new_id,
        source_system=tp.source_system,
        source_tool=tool,
        raw_hash=d.raw_hash,
        field_path=d.field_path,
        trust=trust,
        excerpt=str(value)[:200] if trust is Trust.TRUSTED else None,
    )


_LOC_SAFE = re.compile(r"[^A-Za-z0-9_]")


def _schema_errors(e: ValidationError, limit: int = 3) -> str:
    """Repair text naming each failing field and pydantic's reason, e.g.
    ``claims.0.predicate: Input should be 'NEW_COUNTERPARTIES', ...``. Field names are
    sanitised (model-chosen keys can appear in `loc`) and the input value is never echoed."""
    parts = []
    for err in e.errors()[:limit]:
        loc = ".".join(_LOC_SAFE.sub("_", str(x))[:40] for x in err.get("loc", ())) or "pack"
        msg = str(err.get("msg", "invalid"))[:300]
        parts.append(f"{loc}: {msg}")
    more = e.error_count() - len(parts)
    return "; ".join(parts) + (f"; and {more} more error(s)" if more > 0 else "")


def validate_pack(raw: dict, order: WorkOrder, tool_log: tuple[ToolLogEntry, ...],
                  blobs: BlobStore, policy: Policy) -> EvidencePack:
    try:
        draft = PackDraft.model_validate(raw)
    except ValidationError as e:
        raise PackInvalid(f"schema: {_schema_errors(e)}") from e
    except Exception as e:
        raise PackInvalid(f"schema: {type(e).__name__}") from e

    # Worker-chosen item ids are a free-text channel (FR-54): check them, then
    # renumber e0, e1, ... in draft order and remap every claim reference.
    remap: dict[str, str] = {}
    for d in draft.evidence_items:
        if d.item_id in remap:
            raise PackInvalid("duplicate item_id")
        remap[d.item_id] = f"e{len(remap)}"
    for i, c in enumerate(draft.claims):
        if any(ref not in remap for ref in (*c.evidence_for, *c.evidence_against)):
            raise PackInvalid(f"claim {i}: unknown evidence item")
        if c.subject != order.target_account:
            raise PackInvalid(f"claim {i}: subject is not the order's target account")

    items: dict[str, EvidenceItem] = {}
    for d in draft.evidence_items:
        new_id = remap[d.item_id]
        items[new_id] = _verify_item(d, new_id, tool_log, blobs, policy)

    claims = []
    for i, c in enumerate(draft.claims):
        ev_for = tuple(remap[r] for r in c.evidence_for)
        ev_against = tuple(remap[r] for r in c.evidence_against)
        untrusted_only = all(items[r].trust is Trust.UNTRUSTED for r in ev_for)
        claims.append(Claim(
            claim_id=f"{order.order_id}:c{i}",
            subject=c.subject,
            predicate=c.predicate,
            value=c.value,
            confidence=c.confidence,
            evidence_for=ev_for,
            evidence_against=ev_against,
            untrusted_only=untrusted_only,  # vacuously True with no evidence_for
        ))

    # Kept as declared, but status and stop_reason are normalised to agree.
    if draft.status is PackStatus.COMPLETE:
        stop_reason = StopReason.COMPLETED
    elif draft.stop_reason is StopReason.COMPLETED:
        stop_reason = _last_failure(tool_log)
    else:
        stop_reason = draft.stop_reason

    try:
        pack = EvidencePack(
            order_id=order.order_id,
            claims=tuple(claims),
            evidence_items=tuple(items.values()),
            assumptions=draft.assumptions,
            tool_log=tuple(tool_log),
            status=draft.status,
            stop_reason=stop_reason,
            missing=(),
        )
    except ValidationError as e:
        raise PackInvalid(f"pack: {e.error_count()} error(s)") from e
    return finalize_status(pack, order, tool_log, blobs, policy)


def _missing(order: WorkOrder, tool_log: tuple[ToolLogEntry, ...]) -> tuple[str, ...]:
    fetched = {e.tool for e in tool_log if e.decision == "ALLOWED"}
    return tuple(t for t in order.required_evidence if t not in fetched)


def _last_failure(tool_log: tuple[ToolLogEntry, ...],
                  fallback: StopReason = StopReason.DENIED) -> StopReason:
    """Stop reason of the last non-ALLOWED entry; never COMPLETED (`fallback` if none)."""
    for e in reversed(tool_log):
        if e.decision != "ALLOWED":
            if e.stop_reason is None or e.stop_reason is StopReason.COMPLETED:
                return StopReason.DENIED
            return e.stop_reason
    return fallback


def _missing_profiles(order: WorkOrder, tool_log: tuple[ToolLogEntry, ...],
                      blobs: BlobStore | None, policy: Policy | None) -> tuple[str, ...]:
    """Counterparty profiles this order must hold but does not (rule 7.2.6).

    Code, not the worker, decides the set: the TRUSTED counterparty_id of every inbound
    row on the target account in this order's ALLOWED query_transactions outputs for
    exactly ``{"account_id": target_account, "days": lookback_days}`` (matched by
    args_hash, so a narrowed window or another account cannot shrink the set), less the
    TRUSTED account_id of its ALLOWED get_account_profile outputs. Fails closed:
    no full-window query yields ``query_transactions:<target>``, an output that cannot be
    loaded yields ``<tool>:UNREADABLE``, and no blob access yields
    ``get_account_profile:UNVERIFIED``.
    """
    if PROFILE_TOOL not in order.required_evidence:
        return ()
    if blobs is None or policy is None:
        return (f"{PROFILE_TOOL}:UNVERIFIED",)
    full_window = sha256_hex({"account_id": order.target_account, "days": order.lookback_days})
    required: set[str] = set()
    have: set[str] = set()
    unreadable: set[str] = set()
    full_seen = False
    for e in tool_log:
        if e.decision != "ALLOWED" or e.tool not in (TXN_TOOL, PROFILE_TOOL):
            continue
        if e.tool == TXN_TOOL:
            if e.args_hash != full_window:
                continue
            full_seen = True
        try:
            if e.raw_hash is None:
                raise KeyError("no raw_hash")
            output = blobs.get_json(e.raw_hash)
            if not isinstance(output, dict):
                raise TypeError("output is not an object")
            tv = trusted_view(e.tool, output, policy)
        except Exception:
            unreadable.add(e.tool)
            continue
        if e.tool == TXN_TOOL:
            rows = tv.get("transactions")
            for row in rows if isinstance(rows, list) else ():
                if (isinstance(row, dict) and row.get("direction") == "IN"
                        and row.get("account_id") == order.target_account
                        and isinstance(row.get("counterparty_id"), str)):
                    required.add(row["counterparty_id"])
        elif isinstance(tv.get("account_id"), str):
            have.add(tv["account_id"])
    out = [] if full_seen else [f"{TXN_TOOL}:{order.target_account}"]
    out += [f"{t}:UNREADABLE" for t in sorted(unreadable)]
    out += [f"{PROFILE_TOOL}:{a}" for a in sorted(required - have)]
    return tuple(out)


def verified_tool_log(log: AuditLog, order_id: str,
                      tool_log: tuple[ToolLogEntry, ...]) -> tuple[ToolLogEntry, ...]:
    """The worker's tool_log with every ALLOWED entry that the gateway did not record
    dropped (treated as not fetched). An ALLOWED entry counts only if a TOOL_RESULT in the
    audit log has the same order_id, tool, raw_hash and args_hash. Non-ALLOWED entries are
    kept: they can only make a pack less complete, never more."""
    seen: set[tuple[str, str, str]] = set()
    for e in log.entries(EventType.TOOL_RESULT):
        p = log.payload(e)
        if isinstance(p, dict) and p.get("order_id") == order_id:
            seen.add((str(p.get("tool")), str(p.get("raw_hash")), str(p.get("args_hash"))))
    return tuple(e for e in tool_log if e.decision != "ALLOWED"
                 or (e.tool, str(e.raw_hash), e.args_hash) in seen)


def finalize_status(pack: EvidencePack, order: WorkOrder,
                    tool_log: tuple[ToolLogEntry, ...], blobs: BlobStore | None = None,
                    policy: Policy | None = None) -> EvidencePack:
    """Code-computed missing list and status; idempotent, and the pack's own missing
    entries are kept. Only a COMPLETE pack is downgraded (to PARTIAL); FAILED stays FAILED.
    Without blobs/policy an order that needs counterparty profiles cannot be verified, so
    it is never COMPLETE (fail closed). A gap with no failed or denied call is
    EVIDENCE_UNVERIFIED unless a required tool was never called (DENIED fallback)."""
    tool_gaps = _missing(order, tool_log)
    computed = tool_gaps + _missing_profiles(order, tool_log, blobs, policy)
    missing = tuple(dict.fromkeys(pack.missing + computed))
    if f"{TXN_TOOL}:{order.target_account}" in missing:  # the specific token replaces it
        missing = tuple(m for m in missing if m != TXN_TOOL)
    update: dict[str, Any] = {"missing": missing}
    if missing and pack.status is PackStatus.COMPLETE:
        fallback = StopReason.DENIED if tool_gaps else StopReason.EVIDENCE_UNVERIFIED
        reason = _last_failure(tool_log, fallback)
        update.update(status=PackStatus.PARTIAL, stop_reason=reason)
        profiles = [m.split(":", 1)[1] for m in missing if m.startswith(f"{PROFILE_TOOL}:")
                    and m.split(":", 1)[1] not in ("UNVERIFIED", "UNREADABLE")]
        if reason is StopReason.EVIDENCE_UNVERIFIED and profiles:
            # Distinguishes this gap from the executor's forged-evidence EVIDENCE_UNVERIFIED.
            update["stop_detail"] = "required profiles not fetched: " + ", ".join(
                sorted(profiles))
    return pack.model_copy(update=update)


def _empty(order: WorkOrder, tool_log: tuple[ToolLogEntry, ...], status: PackStatus,
           stop_reason: StopReason, missing: tuple[str, ...]) -> EvidencePack:
    return EvidencePack(order_id=order.order_id, claims=(), evidence_items=(), assumptions=(),
                        tool_log=tuple(tool_log), status=status, stop_reason=stop_reason,
                        missing=missing)


def failed_pack(order: WorkOrder, tool_log: tuple[ToolLogEntry, ...],
                stop_reason: StopReason) -> EvidencePack:
    return _empty(order, tool_log, PackStatus.FAILED, stop_reason, tuple(order.required_evidence))


def partial_pack(order: WorkOrder, tool_log: tuple[ToolLogEntry, ...],
                 stop_reason: StopReason) -> EvidencePack:
    return _empty(order, tool_log, PackStatus.PARTIAL, stop_reason, _missing(order, tool_log))
