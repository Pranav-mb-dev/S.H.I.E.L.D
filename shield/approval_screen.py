"""Approval screen (FR-81): what a human would authorise, with untrusted text rendered inert.

Five sections in a fixed order. Every value is wrapped in `rich.text.Text` after
`strip_controls`, so nothing from a record is ever parsed as markup (NFR-12).
"""
from __future__ import annotations

import re
from typing import Any

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from shield.core.events import EventType
from shield.core.models import Trust
from shield.core.trust import field_at
from shield.runtime import Runtime

H_ACTION = "Proposed action"
H_TRUSTED = "Trusted evidence (systems of record)"
H_DISAGREE = "Disagreement report"
H_UNTRUSTED = "Untrusted items (shown as data)"
H_SUMMARY = "AI-written summary (not verified)"

_CTRL = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def strip_controls(s: Any) -> str:
    """Remove C0/C1 control characters (including ESC) except newline."""
    return _CTRL.sub("", str(s))


def _inert(v: Any) -> Text:
    return Text(strip_controls(v))


def _heading(title: str) -> Text:
    return Text(f"\n== {title} ==", style="bold")


def _value_of(rt: Runtime, raw_hash: str, path: str) -> str:
    try:
        return strip_controls(field_at(rt.blobs.get_json(raw_hash), path))
    except Exception:
        return "<unavailable>"


def _last_confirmed_state(rt: Runtime, case_id: str) -> str | None:
    """Latest READBACK / ACTION_RESULT entry for this case, by log index."""
    best: tuple[int, str] | None = None
    for et in (EventType.READBACK, EventType.ACTION_RESULT):
        for e in rt.log.entries(et):
            p = rt.log.payload(e)
            if not (isinstance(p, dict) and p.get("case_id") == case_id):
                continue
            if et is EventType.READBACK:
                text = f"{p.get('observed')} (read back from the bank)"
            else:
                text = f"action result {p.get('outcome')}: {p.get('detail', '')}"
            if best is None or e.index > best[0]:
                best = (e.index, text)
    return best[1] if best else None


def _expiry(rt: Runtime, action_hash: str) -> str:
    row = rt.conn.execute("SELECT expires_at FROM approvals WHERE action_hash=?",
                          (action_hash,)).fetchone()
    return row[0] if row else "unknown"


def render_approval_screen(rt: Runtime, case_id: str) -> Group:
    parts: list[RenderableType] = []
    pa = rt.cases.artifact(case_id, "pending_action")
    packs = rt.cases.packs(case_id)

    parts.append(_heading(H_ACTION))
    if isinstance(pa, dict):
        t = Table.grid(padding=(0, 2))
        t.add_column(no_wrap=True)
        t.add_column(no_wrap=False, overflow="fold")  # the action hash is never truncated
        status = rt.cases.status(case_id)
        reasons = ", ".join(r.value for r in rt.cases.stop_reasons(case_id)) or "-"
        for k, v in (("Case status", status.value if status else "unknown"),
                     ("Stop reasons", reasons),
                     ("Action", pa.get("action")), ("Target", pa.get("target")),
                     ("Action hash", pa.get("action_hash")),
                     ("Expires", _expiry(rt, str(pa.get("action_hash")))),
                     ("State when requested", pa.get("state_at_request"))):
            t.add_row(k, _inert(v))
        last = _last_confirmed_state(rt, case_id)
        if last:
            t.add_row("Last confirmed account state", _inert(last))
        parts.append(t)
    else:
        parts.append(Text("(no pending action)"))

    items = [(p.order_id, i) for p in packs for i in p.evidence_items]

    parts.append(_heading(H_TRUSTED))
    tt = Table("Field path", "Value", "Raw hash")
    for _, i in items:
        if i.trust is Trust.TRUSTED:
            tt.add_row(_inert(i.field_path), _inert(_value_of(rt, i.raw_hash, i.field_path)),
                       _inert(i.raw_hash[:16]))
    parts.append(tt)

    parts.append(_heading(H_DISAGREE))
    comp = rt.cases.artifact(case_id, "comparison")
    groups = comp.get("groups", []) if isinstance(comp, dict) else []
    conflicts = [g for g in groups if isinstance(g, dict) and g.get("kind") == "CONFLICT"]
    if not conflicts:
        parts.append(Text("No disagreements."))
    for g in conflicts:
        sides = "  vs  ".join(str(s.get("value")) for s in g.get("sides", []))
        parts.append(_inert(f"{g.get('subject')} {g.get('predicate')}: {sides}"))

    parts.append(_heading(H_UNTRUSTED))
    n = 0
    for order_id, i in items:
        if i.trust is not Trust.TRUSTED:
            n += 1
            parts.append(Text.assemble(
                _inert(f"[{order_id}] {i.source_tool} {i.field_path}: "),
                _inert(_value_of(rt, i.raw_hash, i.field_path))))
    if not n:
        parts.append(Text("(none)"))

    parts.append(_heading(H_SUMMARY))
    summary = rt.cases.artifact(case_id, "summary")
    parts.append(_inert(summary) if summary else Text("(none)"))
    return Group(*parts)
