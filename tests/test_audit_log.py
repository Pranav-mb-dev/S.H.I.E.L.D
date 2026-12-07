import sqlite3
import time

import pytest

from shield.core.audit_log import AuditLog, AuditWriteError
from shield.core.blobs import BlobCorrupt, BlobMissing, BlobStore
from shield.core.events import EventType

P = "p" * 64


def test_chain_verifies(log):
    [log.append(EventType.ORDER, "t", {"i": i}, P) for i in range(5)]
    assert log.verify_chain() is None


def test_update_and_delete_rejected_by_trigger(log, conn):  # FR-10
    log.append(EventType.ORDER, "t", {}, P)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE log SET actor='x'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM log")


def test_edit_detected_at_row(log, conn):  # FR-11
    for i in range(6):
        log.append(EventType.ORDER, "t", {"i": i}, P)
    conn.execute("DROP TRIGGER log_no_update")
    conn.execute("UPDATE log SET actor='evil' WHERE idx=3")
    assert log.verify_chain() == 3


def test_payload_blob_tamper_detected(log, conn):
    es = [log.append(EventType.ORDER, "t", {"i": i}, P) for i in range(5)]
    conn.execute("UPDATE blobs SET data=? WHERE hash=?", (b'{"i":99}', es[2].payload_ref))
    assert log.verify_chain() == 2


def test_missing_blob_detected(log, conn):
    es = [log.append(EventType.ORDER, "t", {"i": i}, P) for i in range(4)]
    conn.execute("DELETE FROM blobs WHERE hash=?", (es[1].payload_ref,))
    assert log.verify_chain() == 1


def test_every_entry_carries_policy_hash(log):  # FR-02
    e = log.append(EventType.ORDER, "t", {}, "a" * 64)
    assert e.policy_hash == "a" * 64


def test_genesis_link_and_chaining(log):
    a = log.append(EventType.ORDER, "t", {"a": 1}, P)
    b = log.append(EventType.CHECKPOINT, "t", {"b": 2}, P)
    assert a.index == 0 and a.prev_hash == "0" * 64
    assert b.index == 1 and b.prev_hash == a.entry_hash
    assert a.timestamp < b.timestamp


def test_entries_filter_and_payload(log):
    log.append(EventType.ORDER, "t", {"a": 1}, P)
    log.append(EventType.CHECKPOINT, "t", {"b": 2}, P)
    got = log.entries(EventType.CHECKPOINT)
    assert len(got) == 1 and log.payload(got[0]) == {"b": 2}
    assert len(log.entries()) == 2


def test_audit_log_has_no_mutators():
    assert not any(n for n in dir(AuditLog) if n.startswith(("update", "delete", "remove")))


def test_failed_append_raises_and_leaves_no_row(log, conn):
    with pytest.raises(AuditWriteError):
        log.append(EventType.ORDER, "t", {"bad": object()}, P)
    assert log.entries() == []
    conn.execute("DROP TABLE log")
    with pytest.raises(AuditWriteError):
        log.append(EventType.ORDER, "t", {}, P)


def test_failure_after_blob_write_rolls_back_blob(log, conn, monkeypatch):
    monkeypatch.setattr("shield.core.audit_log._hash", lambda *a: 1 / 0)
    with pytest.raises(AuditWriteError):
        log.append(EventType.ORDER, "t", {"x": 1}, P)
    assert conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0] == 0


def test_blob_store(conn):
    b = BlobStore(conn)
    h = b.put(b"abc")
    assert b.put(b"abc") == h and b.get(h) == b"abc"
    assert b.get_json(b.put_json({"z": 1})) == {"z": 1}
    with pytest.raises(BlobMissing):
        b.get("0" * 64)
    conn.execute("UPDATE blobs SET data=? WHERE hash=?", (b"x", h))
    with pytest.raises(BlobCorrupt):
        b.get(h)


def test_verify_10k_under_5s(log):  # NFR-03
    for i in range(10_000):
        log.append(EventType.ORDER, "t", {"i": i}, P)
    t = time.perf_counter()
    assert log.verify_chain() is None
    assert time.perf_counter() - t < 5.0
