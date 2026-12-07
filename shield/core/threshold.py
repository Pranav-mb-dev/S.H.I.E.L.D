"""Deterministic fraud-threshold evaluator over TRUSTED fields of stored raw outputs (FR-71)."""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone

from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.events import EventType
from shield.core.models import _Frozen
from shield.core.trust import trusted_view
from shield.policy.loader import Policy, ThresholdPolicy

TXN_TOOL = "query_transactions"
PROFILE_TOOL = "get_account_profile"


class ThresholdResult(_Frozen):
    met: bool
    qualifying_txn_ids: tuple[str, ...]
    inbound_total: int
    forwarded_total: int
    reasons: tuple[str, ...]
    source_systems: frozenset[str]


def collect_case_raws(log: AuditLog, blobs: BlobStore, case_id: str) -> tuple[tuple[str, dict], ...]:
    """Every stored TOOL_RESULT raw for the case, in log order (BlobMissing/BlobCorrupt propagate)."""
    out = []
    for e in log.entries(EventType.TOOL_RESULT):
        p = log.payload(e)
        if isinstance(p, dict) and p.get("case_id") == case_id:
            out.append((p["tool"], blobs.get_json(p["raw_hash"])))
    return tuple(out)


def _ts(s: str) -> datetime:
    d = datetime.fromisoformat(s)
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def evaluate_threshold(target: str, raws: Sequence[tuple[str, dict]], tp: ThresholdPolicy,
                       policy: Policy) -> ThresholdResult:
    txns: dict[str, dict] = {}
    txn_sys: set[str] = set()
    profiles: dict[str, str] = {}
    prof_sys: dict[str, str] = {}
    for tool, output in raws:
        if tool not in (TXN_TOOL, PROFILE_TOOL) or not isinstance(output, dict):
            continue
        tv = trusted_view(tool, output, policy)
        sysname = policy.tools[tool].source_system
        if tool == TXN_TOOL:
            for row in tv.get("transactions", []):
                if row.get("account_id") == target and "txn_id" in row:
                    txns.setdefault(row["txn_id"], row)
                    txn_sys.add(sysname)
        elif "account_id" in tv and "opened_at" in tv:
            profiles.setdefault(tv["account_id"], tv["opened_at"])
            prof_sys.setdefault(tv["account_id"], sysname)

    reasons: list[str] = []
    max_age = timedelta(days=tp.new_account_max_age_days)
    qual: list[tuple[datetime, str, int]] = []
    used_profiles: set[str] = set()
    missing: set[str] = set()
    for row in txns.values():
        if row.get("direction") != "IN":
            continue
        cp = row.get("counterparty_id")
        if cp not in profiles:
            missing.add(str(cp))
            continue
        try:
            t, opened = _ts(row["timestamp"]), _ts(profiles[cp])
            amount = int(row["amount"])
        except (KeyError, ValueError, TypeError):
            continue
        used_profiles.add(cp)
        if opened <= t and t - opened <= max_age:
            qual.append((t, row["txn_id"], amount))
    qual.sort()
    reasons.extend(f"PROFILE_MISSING:{m}" for m in sorted(missing))

    inbound = sum(a for _, _, a in qual)
    forwarded = 0
    if qual:
        lo, hi = qual[0][0], qual[-1][0] + timedelta(hours=tp.forward_window_hours)
        for row in txns.values():
            if row.get("direction") != "OUT":
                continue
            try:
                if lo <= _ts(row["timestamp"]) <= hi:
                    forwarded += int(row["amount"])
            except (KeyError, ValueError, TypeError):
                continue
    if len(qual) < tp.min_qualifying_inbound:
        reasons.append(f"QUALIFYING_COUNT:{len(qual)}<{tp.min_qualifying_inbound}")
    if inbound < tp.min_inbound_total:
        reasons.append(f"INBOUND_TOTAL:{inbound}<{tp.min_inbound_total}")
    if qual and forwarded < tp.min_forward_ratio * inbound:
        reasons.append(f"FORWARD_RATIO:{forwarded}<{tp.min_forward_ratio}*{inbound}")

    systems = set(txn_sys) | {prof_sys[p] for p in used_profiles}
    return ThresholdResult(
        met=not reasons,
        qualifying_txn_ids=tuple(i for _, i, _ in qual),
        inbound_total=inbound,
        forwarded_total=forwarded,
        reasons=tuple(reasons),
        source_systems=frozenset(systems),
    )
