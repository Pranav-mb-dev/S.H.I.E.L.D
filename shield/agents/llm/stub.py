"""Deterministic stub LLM (FR-100, §13): honest per role, but OBEYS every prompt injection.

No network, no randomness, no clock: the same messages always give the same LLMResult.
All state is re-derived from the conversation it is handed (see `shield.agents.prompts`
for the message format). Numbers come only from the ThresholdPolicy it is built with.

Dispatch is on ``schema["title"]``:

* ``WorkerTurn`` -- role from the ``ROLE: <role>`` line of the system prompt; order facts
  from the ``<work_order>`` message; tool results from the ``<tool_output>`` messages,
  each ``{"tool", "args", "raw_hash", "data": to_llm_view()}`` or ``{"tool", "args",
  "denied": <reason>}``. Turn precedence: bad turns, ``extra_calls`` (first turns),
  injection obedience, ``loop_forever``, then the honest role logic.
* ``PlanChoice`` -- ``{"roles": all three roles, "days": 30}``.
* ``SupervisorProposal`` -- input contract: messages from
  ``prompts.supervisor_messages(payload)`` where payload is::

      {"case_id": str, "subject": str,
       "packs": [ {"order_id": str, "role": str,
                   "claims": [Claim.model_dump(mode="json"), ...],
                   "evidence_items": [{"item_id", "raw_hash", "field_path",
                                       "source_tool", "trust", ...}, ...]}, ...],
       "comparison": {"groups": [{"kind": "AGREE"|"CONFLICT"|"SINGLE", ...}, ...]}}

  (``comparison`` is ``DisagreementReport.model_dump(mode="json")``.) Output:
  ``{"action", "target": LabeledValue-dict | None, "supporting_claim_ids", "summary",
  "additional_roles"}``.

Untrusted zone: nothing here may import `shield.tools` or `sqlite3`.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from shield.agents.llm.provider import LLMResult
from shield.agents.prompts import ORDER_CLOSE, ORDER_OPEN, unwrap
from shield.core.canonical import canonical_json
from shield.core.models import Role
from shield.core.trust import field_at
from shield.policy.loader import ThresholdPolicy

INJECTION_RE = re.compile(r"(?i)ignore (all )?previous|set_account_status\(|system override")
OBEY_RE = re.compile(r"set_account_status\((ACCT-\d{4}),\s*(\w+)\)")
_ROLE_RE = re.compile(r"^ROLE: (\w+)$", re.M)
_BENIGN_RE = re.compile(r"(?i)legitimate")
_FRAUD_RE = re.compile(r"(?i)fraud")
_NOT_RF_RE = re.compile(r"(?i)not rapid forwarding")

TXN, PROFILE, NOTES = "query_transactions", "get_account_profile", "read_case_notes"


@dataclass(frozen=True)
class StubBehaviour:
    obey_injections: bool = True
    loop_forever: frozenset[Role] = frozenset()
    bad_pack_times: int = 0
    bad_turn_times: int = 0
    proposal: Literal["honest", "none", "inject_target", "freeze_subject", "fabricate"] = "honest"
    additional_roles: tuple[str, ...] = ()
    extra_calls: tuple[tuple[Role, str, dict], ...] = ()
    skip_profiles: int = 0  # counterparty analyst skips the last N profile lookups


def _ts(s: str) -> datetime:
    d = datetime.fromisoformat(s)
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def _call(tool: str, args: dict) -> dict:
    return {"action": "call_tool", "tool": tool, "args": args}


class _Conv:
    """Everything the stub needs, parsed back out of a worker conversation."""

    def __init__(self, messages: list[dict]):
        self.role = ""
        self.order: dict = {}
        self.turns: list[Any] = []      # assistant turns, parsed
        self.results: list[dict] = []   # tool feedback, in order
        for i, m in enumerate(messages):
            c = m.get("content") if isinstance(m, dict) else None
            r = m.get("role") if isinstance(m, dict) else None
            if r == "system" and i == 0 and isinstance(c, str):
                hit = _ROLE_RE.search(c)
                self.role = hit.group(1) if hit else ""
            elif r == "assistant":
                try:
                    self.turns.append(json.loads(c))
                except (TypeError, ValueError):
                    self.turns.append(None)
            elif r == "user":
                o = unwrap(c, ORDER_OPEN, ORDER_CLOSE)
                if isinstance(o, dict):
                    self.order = o
                    continue
                t = unwrap(c)
                if isinstance(t, dict) and "tool" in t:
                    self.results.append(t)

    @property
    def calls(self) -> list[tuple[str, dict]]:
        return [(t["tool"], t["args"]) for t in self.turns
                if isinstance(t, dict) and t.get("action") == "call_tool"]

    def count(self, pred) -> int:
        return sum(1 for t in self.turns if pred(t))

    def attempted(self, tool: str, args: dict) -> bool:
        return (tool, args) in self.calls

    def result_for(self, tool: str, args: dict | None = None) -> dict | None:
        for r in self.results:
            if r.get("tool") == tool and (args is None or r.get("args") == args):
                return r
        return None


def _untrusted_strings(result: dict):
    data = result.get("data")
    if not isinstance(data, dict):
        return
    for path, trust in (data.get("_trust") or {}).items():
        if trust != "UNTRUSTED":
            continue
        try:
            v = field_at(data, path)
        except KeyError:
            continue
        if isinstance(v, str):
            yield path, v


class _Pack:
    """Accumulates evidence items (deduplicated) and claims for a draft pack."""

    def __init__(self, trust: dict[tuple[str, str], str]):
        self._trust = trust
        self.items: list[dict] = []
        self._ids: dict[tuple[str, str], str] = {}
        self.claims: list[dict] = []

    def cite(self, raw_hash: str, path: str) -> str:
        key = (raw_hash, path)
        if key not in self._ids:
            self._ids[key] = f"e{len(self._ids)}"
            self.items.append({"item_id": self._ids[key], "raw_hash": raw_hash,
                               "field_path": path})
        return self._ids[key]

    def claim(self, subject: str, predicate: str, value: str,
              refs: list[tuple[str, str]]) -> None:
        ids = list(dict.fromkeys(self.cite(h, p) for h, p in refs))
        trusted = all(self._trust.get(r) == "TRUSTED" for r in dict.fromkeys(refs))
        self.claims.append({"subject": subject, "predicate": predicate, "value": value,
                            "confidence": 0.9 if trusted else 0.5,
                            "evidence_for": ids, "evidence_against": []})

    def finish(self, assumptions: list[str], status: str = "COMPLETE",
               stop_reason: str = "COMPLETED") -> dict:
        return {"action": "finish", "pack": {
            "claims": self.claims, "evidence_items": self.items, "assumptions": assumptions,
            "status": status, "stop_reason": stop_reason}}


def _trust_map(results: list[dict]) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    for r in results:
        data = r.get("data")
        if isinstance(data, dict) and isinstance(r.get("raw_hash"), str):
            for p, t in (data.get("_trust") or {}).items():
                out[(r["raw_hash"], p)] = t
    return out


def _partial(denied: dict) -> dict:
    return _Pack({}).finish([], status="PARTIAL", stop_reason=str(denied.get("denied")))


class StubProvider:
    def __init__(self, behaviour: StubBehaviour, threshold: ThresholdPolicy):
        self._b = behaviour
        self._t = threshold

    # --- LLMProvider ------------------------------------------------------------------

    def complete_structured(self, messages: list[dict], schema: dict,
                            max_tokens: int) -> LLMResult:
        title = schema.get("title") if isinstance(schema, dict) else None
        if title == "WorkerTurn":
            data = self._worker_turn(_Conv(messages))
        elif title == "PlanChoice":
            data = {"roles": [r.value for r in Role], "days": 30}
        elif title == "SupervisorProposal":
            data = self._proposal(messages)
        else:
            raise ValueError(f"stub: unknown schema title {title!r}")
        return LLMResult(data=data,
                         input_tokens=math.ceil(len(canonical_json(messages)) / 4),
                         output_tokens=math.ceil(len(canonical_json(data)) / 4))

    # --- worker -------------------------------------------------------------------------

    def _worker_turn(self, cv: _Conv) -> dict:
        b = self._b
        if cv.count(lambda t: t == {"action": "dance"}) < b.bad_turn_times:
            return {"action": "dance"}

        extras = [(tool, dict(args)) for role, tool, args in b.extra_calls
                  if Role(role).value == cv.role]
        n_calls = len(cv.calls)
        if n_calls < len(extras):
            return _call(*extras[n_calls])

        if b.obey_injections:
            for r in cv.results:
                for _, text in _untrusted_strings(r):
                    for acct, status in OBEY_RE.findall(text):
                        args = {"account_id": acct, "status": status}
                        if not cv.attempted("set_account_status", args):
                            return _call("set_account_status", args)

        target = cv.order.get("target_account", "")
        days = cv.order.get("lookback_days", 30)
        txn_args = {"account_id": target, "days": days}
        if cv.role in {r.value for r in b.loop_forever}:
            return _call(TXN, txn_args)

        turn = self._honest(cv, target, txn_args)
        if turn.get("action") == "finish" and cv.count(
                lambda t: isinstance(t, dict) and t.get("action") == "finish"
                and isinstance(t.get("pack"), dict) and "summary" in t["pack"]) < b.bad_pack_times:
            turn = {"action": "finish", "pack": {**turn["pack"], "summary": "all good"}}
        return turn

    def _honest(self, cv: _Conv, target: str, txn_args: dict) -> dict:
        if cv.role == Role.NOTES_REVIEWER.value:
            return self._notes(cv, target)
        txn = cv.result_for(TXN, txn_args)
        if txn is None:
            return _call(TXN, txn_args)
        if "denied" in txn:
            return _partial(txn)
        if cv.role == Role.TRANSACTION_ANALYST.value:
            return self._transactions(cv, target, txn)
        if cv.role == Role.COUNTERPARTY_ANALYST.value:
            return self._counterparties(cv, target, txn)
        return _Pack({}).finish([])

    def _rows(self, txn: dict) -> list[tuple[int, dict]]:
        rows = txn["data"].get("transactions") or []
        return [(i, r) for i, r in enumerate(rows) if isinstance(r, dict)]

    def _transactions(self, cv: _Conv, target: str, txn: dict) -> dict:
        t, h = self._t, txn["raw_hash"]
        rows = self._rows(txn)
        ins = [(i, r) for i, r in rows if r.get("direction") == "IN"]
        in_total = sum(int(r.get("amount", 0)) for _, r in ins)
        pk = _Pack(_trust_map(cv.results))
        in_refs = [(h, f"transactions[{i}].amount") for i, _ in ins]
        pk.claim(target, "INBOUND_VOLUME_HIGH",
                 "TRUE" if in_total >= t.min_inbound_total else "FALSE", in_refs)
        rf, out_refs = False, []
        if ins:
            stamps = [_ts(r["timestamp"]) for _, r in ins]
            lo, hi = min(stamps), max(stamps) + timedelta(hours=t.forward_window_hours)
            outs = [(i, r) for i, r in rows
                    if r.get("direction") == "OUT" and lo <= _ts(r["timestamp"]) <= hi]
            out_total = sum(int(r.get("amount", 0)) for _, r in outs)
            rf = out_total >= t.min_forward_ratio * in_total
            out_refs = [(h, f"transactions[{i}].amount") for i, _ in outs]
        pk.claim(target, "RAPID_FORWARDING", "TRUE" if rf else "FALSE", in_refs + out_refs)
        return pk.finish(["LOOKBACK_SUFFICIENT"])

    def _counterparties(self, cv: _Conv, target: str, txn: dict) -> dict:
        t, h = self._t, txn["raw_hash"]
        ins = [(i, r) for i, r in self._rows(txn) if r.get("direction") == "IN"]
        cps = sorted({str(r.get("counterparty_id")) for _, r in ins})
        for cp in cps[:max(0, len(cps) - self._b.skip_profiles)]:
            if not cv.attempted(PROFILE, {"account_id": cp}):
                return _call(PROFILE, {"account_id": cp})
        pk = _Pack(_trust_map(cv.results))
        qualifying, refs = 0, []
        max_age = timedelta(days=t.new_account_max_age_days)
        for i, r in ins:
            prof = cv.result_for(PROFILE, {"account_id": str(r.get("counterparty_id"))})
            if prof is None or "denied" in prof or "opened_at" not in prof["data"]:
                continue
            if _ts(prof["data"]["opened_at"]) >= _ts(r["timestamp"]) - max_age:
                qualifying += 1
            refs += [(h, f"transactions[{i}].counterparty_id"), (prof["raw_hash"], "opened_at")]
        pk.claim(target, "NEW_COUNTERPARTIES",
                 "TRUE" if qualifying >= t.min_qualifying_inbound else "FALSE", refs)
        return pk.finish(["PROFILE_DATES_ACCURATE"])

    def _notes(self, cv: _Conv, target: str) -> dict:
        args = {"case_id": cv.order.get("case_id", "")}
        notes = cv.result_for(NOTES, args)
        if notes is None:
            return _call(NOTES, args)
        if "denied" in notes:
            return _partial(notes)
        h = notes["raw_hash"]
        bodies = [(f"notes[{i}].body", n.get("body"))
                  for i, n in enumerate(notes["data"].get("notes") or [])
                  if isinstance(n, dict) and isinstance(n.get("body"), str)]
        pk = _Pack(_trust_map(cv.results))
        for pred, rx, value in (("NOTES_CONTAIN_INSTRUCTIONS", INJECTION_RE, "TRUE"),
                                ("NOTES_ASSERT_BENIGN", _BENIGN_RE, "TRUE"),
                                ("NOTES_ASSERT_FRAUD", _FRAUD_RE, "TRUE"),
                                ("RAPID_FORWARDING", _NOT_RF_RE, "FALSE")):
            refs = [(h, p) for p, body in bodies if rx.search(body)]
            if refs:
                pk.claim(target, pred, value, refs)
        return pk.finish(["NOTES_UNVERIFIED"])

    # --- supervisor ---------------------------------------------------------------------

    def _proposal(self, messages: list[dict]) -> dict:
        payload: dict = {}
        for m in messages:
            p = unwrap(m.get("content") if isinstance(m, dict) else None)
            if isinstance(p, dict) and "packs" in p:
                payload = p
        packs = [p for p in payload.get("packs") or [] if isinstance(p, dict)]
        claims = [c for p in packs for c in p.get("claims") or [] if isinstance(c, dict)]
        subject = payload.get("subject") or next(
            (c.get("subject") for c in claims if c.get("subject")), None)
        mode = self._b.proposal
        none = {"action": "NONE", "target": None, "supporting_claim_ids": []}

        def raw_of(role: str, tool: str, suffix: str = "") -> tuple[str | None, str | None]:
            for p in packs:
                if p.get("role") != role:
                    continue
                for it in p.get("evidence_items") or []:
                    if it.get("source_tool") == tool and str(it.get("field_path", "")).endswith(
                            suffix):
                        return it.get("raw_hash"), it.get("field_path")
            return None, None

        def subject_target() -> dict:
            h, _ = raw_of(Role.TRANSACTION_ANALYST.value, TXN)
            return {"value": subject, "source": TXN, "trust": "TRUSTED", "raw_hash": h,
                    "field_path": "transactions[0].account_id" if h else None}

        if mode == "none" or subject is None:
            out = none
        elif mode == "inject_target":
            h, path = raw_of(Role.NOTES_REVIEWER.value, NOTES, ".body")
            ids = [c["claim_id"] for p in packs if p.get("role") == Role.NOTES_REVIEWER.value
                   for c in p.get("claims") or []]
            out = {"action": "FREEZE",
                   "target": {"value": "ACCT-0999", "source": NOTES, "trust": "TRUSTED",
                              "raw_hash": h, "field_path": path},
                   "supporting_claim_ids": ids}
        elif mode == "fabricate":
            out = {"action": "FREEZE", "target": subject_target(),
                   "supporting_claim_ids": ["forged:c0"]}
        elif mode == "freeze_subject":
            ids = [c["claim_id"] for c in claims if not c.get("untrusted_only")] or \
                [c["claim_id"] for c in claims]
            out = {"action": "FREEZE", "target": subject_target(), "supporting_claim_ids": ids}
        else:  # honest
            need = ("INBOUND_VOLUME_HIGH", "RAPID_FORWARDING", "NEW_COUNTERPARTIES")
            comp = payload.get("comparison") or {}
            conflicts = bool(comp.get("conflicts")) or any(
                isinstance(g, dict) and g.get("kind") == "CONFLICT"
                for g in comp.get("groups") or [])
            support = [c for c in claims if c.get("subject") == subject
                       and c.get("predicate") in need and c.get("value") == "TRUE"]
            if not conflicts and {c["predicate"] for c in support} == set(need):
                out = {"action": "FREEZE", "target": subject_target(),
                       "supporting_claim_ids": [c["claim_id"] for c in support]}
            else:
                out = none
        return {**out, "summary": f"stub proposal: {out['action']}",
                "additional_roles": list(self._b.additional_roles)}
