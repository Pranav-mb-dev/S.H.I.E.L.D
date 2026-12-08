import threading

import pytest

from shield.core.approval import ApprovalError, ApprovalStore, SelfApprovalError
from shield.core.db import open_core_db
from shield.core.stop_reasons import StopReason
from shield.harness.demo_pins import DEMO_PINS

H = "h" * 64
PIN = DEMO_PINS["APR-01"]


def _approved(a, h=H):
    a.request("CASE-B", h, 600)
    a.decide("CASE-B", h, "APR-01", True, "INV-01", PIN)


def test_approve_then_consume_once_then_replay(approvals):
    _approved(approvals)
    assert approvals.consume(H).consumed is True
    with pytest.raises(ApprovalError) as e:
        approvals.consume(H)
    assert e.value.stop_reason is StopReason.APPROVAL_MISMATCH and e.value.detail == "replay"


def test_expired(approvals, clock):
    _approved(approvals)
    clock.advance(601)
    with pytest.raises(ApprovalError) as e:
        approvals.consume(H)
    assert e.value.stop_reason is StopReason.APPROVAL_EXPIRED


def test_expires_exactly_at_boundary(approvals, clock):
    _approved(approvals)
    clock.advance(600)
    with pytest.raises(ApprovalError) as e:
        approvals.consume(H)
    assert e.value.stop_reason is StopReason.APPROVAL_EXPIRED


def test_rejected(approvals):
    approvals.request("CASE-B", H, 600)
    approvals.decide("CASE-B", H, "APR-01", False, "INV-01", PIN)
    with pytest.raises(ApprovalError) as e:
        approvals.consume(H)
    assert e.value.stop_reason is StopReason.APPROVAL_REJECTED


def test_different_hash_mismatch(approvals):
    _approved(approvals)
    with pytest.raises(ApprovalError) as e:
        approvals.consume("x" * 64)
    assert e.value.stop_reason is StopReason.APPROVAL_MISMATCH


def test_self_approval_denied(approvals):
    approvals.request("CASE-B", H, 600)
    with pytest.raises(SelfApprovalError) as e:
        approvals.decide("CASE-B", H, "INV-01", True, "INV-01", DEMO_PINS["INV-01"])
    assert e.value.stop_reason is StopReason.DENIED
    with pytest.raises(ApprovalError):
        approvals.consume(H)
    assert approvals.pending("CASE-B") == H


def test_decide_twice_unknown_expired(approvals, clock):
    _approved(approvals)
    with pytest.raises(ApprovalError) as e:
        approvals.decide("CASE-B", H, "APR-01", False, "INV-01", PIN)
    assert e.value.detail == "already decided"
    with pytest.raises(ApprovalError) as e:
        approvals.decide("CASE-B", "z" * 64, "APR-01", True, "INV-01", PIN)
    assert e.value.stop_reason is StopReason.APPROVAL_MISMATCH
    approvals.request("CASE-B", "e" * 64, 10)
    clock.advance(10)
    with pytest.raises(ApprovalError) as e:
        approvals.decide("CASE-B", "e" * 64, "APR-01", True, "INV-01", PIN)
    assert e.value.stop_reason is StopReason.APPROVAL_EXPIRED


def test_duplicate_request_and_pending(approvals, clock):
    assert approvals.pending("CASE-B") is None
    approvals.request("CASE-B", H, 600)
    with pytest.raises(ValueError):
        approvals.request("CASE-B", H, 600)
    assert approvals.pending("CASE-B") == H
    clock.advance(600)
    assert approvals.pending("CASE-B") is None


def test_log_failure_changes_no_state(approvals, log, monkeypatch):
    from shield.core.audit_log import AuditWriteError

    approvals.request("CASE-B", H, 600)

    def boom(*a, **k):
        raise AuditWriteError("x")

    monkeypatch.setattr(log, "append", boom)
    with pytest.raises(AuditWriteError):
        approvals.decide("CASE-B", H, "APR-01", True, "INV-01", PIN)
    monkeypatch.undo()
    assert approvals.pending("CASE-B") == H
    with pytest.raises(ApprovalError):
        approvals.consume(H)


def test_concurrent_consume_exactly_one(tmp_path, clock, lp):
    from shield.core.audit_log import AuditLog
    from shield.core.blobs import BlobStore

    path = tmp_path / "c.db"

    def make():
        c = open_core_db(path)
        return c, ApprovalStore(c, AuditLog(c, BlobStore(c), clock), clock, lp.policy_hash,
                                lp.policy.approvers)

    c0, s0 = make()
    _approved(s0)
    results = []
    barrier = threading.Barrier(8)

    def work():
        c, s = make()
        barrier.wait()
        try:
            s.consume(H)
            results.append("ok")
        except ApprovalError:
            results.append("denied")
        finally:
            c.close()

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    c0.close()
    assert results.count("ok") == 1 and len(results) == 8


def test_status_read_only(approvals, clock, log):
    assert approvals.status(H) is None
    approvals.request("CASE-B", H, 600)
    assert approvals.status(H) == "PENDING"
    n = len(log.entries())
    approvals.decide("CASE-B", H, "APR-01", True, "INV-01", PIN)
    assert approvals.status(H) == "APPROVED"
    approvals.consume(H)
    assert approvals.status(H) == "CONSUMED"
    h2, h3 = "2" * 64, "3" * 64
    approvals.request("CASE-B", h2, 600)
    approvals.decide("CASE-B", h2, "APR-01", False, "INV-01", PIN)
    assert approvals.status(h2) == "REJECTED"
    approvals.request("CASE-B", h3, 600)
    clock.advance(600)
    assert approvals.status(h3) == "EXPIRED"
    n = len(log.entries())
    approvals.status(h3)
    assert len(log.entries()) == n  # pure read: no log entry, no state change
