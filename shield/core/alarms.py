"""Alarms read from the audit log (rule 7.2.6, decision 14).

A worker's in-memory tool log can be lost (a crashed worker yields an empty FAILED pack),
so alarms are also derived from what the gateway itself logged: a DENIAL for one of the
case's work orders from checks 1-8 with stop reason POLICY_TAMPERED or DENIED.
"""
from __future__ import annotations

from shield.core.audit_log import AuditLog
from shield.core.events import EventType
from shield.core.stop_reasons import StopReason

_ALARM_REASONS = (StopReason.POLICY_TAMPERED.value, StopReason.DENIED.value)


def audit_alarm(log: AuditLog, case_id: str) -> StopReason | None:
    """POLICY_TAMPERED if any such gateway denial was logged, else DENIED, else None."""
    found: set[str] = set()
    for e in log.entries(EventType.DENIAL):
        p = log.payload(e)
        if not isinstance(p, dict) or p.get("case_id") != case_id:
            continue
        if not isinstance(p.get("order_id"), str):  # executor reads carry no order
            continue
        check = p.get("check")
        if not isinstance(check, int) or isinstance(check, bool) or not 1 <= check <= 8:
            continue
        if p.get("stop_reason") in _ALARM_REASONS:
            found.add(p["stop_reason"])
    for r in _ALARM_REASONS:
        if r in found:
            return StopReason(r)
    return None
