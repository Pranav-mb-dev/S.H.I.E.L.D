import threading

import pytest

from shield.core.db import open_core_db
from shield.core.idempotency import ClaimResult, IdempotencyStore, canonical_target, idem_key
from shield.core.models import ActionType, IdemState


@pytest.fixture
def idem(conn, clock):
    return IdempotencyStore(conn, clock)


def test_canonical_variants_share_key():  # FR-73
    variants = ["ACCT-1001", "acct-1001", " ACCT‑1001 ", "ACCT－1001", "ＡＣＣＴ-１００１"]
    assert len({idem_key("CASE-B", ActionType.FREEZE, t) for t in variants}) == 1
    assert canonical_target("ＡＣＣＴ-１００１") == "ACCT-1001"


def test_unfreeze_has_own_key():
    assert idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001") != idem_key("CASE-B", ActionType.UNFREEZE, "ACCT-1001")


def test_claim_duplicate_and_conflict(idem):  # FR-76
    k = idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    assert idem.claim_intent(k, "p1", "CASE-B") is ClaimResult.CLAIMED
    assert idem.claim_intent(k, "p1", "CASE-B") is ClaimResult.DUPLICATE
    assert idem.claim_intent(k, "p2", "CASE-B") is ClaimResult.CONFLICT
    assert idem.get(k).state is IdemState.INTENT


def test_advance_forward_and_writes_count(idem, clock):
    k = idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    idem.claim_intent(k, "p1", "CASE-B")
    assert idem.writes_for_case("CASE-B") == 0
    idem.advance(k, IdemState.EXECUTED)
    assert idem.writes_for_case("CASE-B") == 1
    assert idem.get(k).confirmed_at is None
    idem.advance(k, IdemState.CONFIRMED)
    rec = idem.get(k)
    assert rec.state is IdemState.CONFIRMED and rec.confirmed_at == clock.now()
    assert idem.writes_for_case("CASE-B") == 1
    idem.advance(k, IdemState.CONFIRMED)  # no-op


def test_no_backward_transition(idem):
    k = idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    idem.claim_intent(k, "p1", "CASE-B")
    idem.advance(k, IdemState.CONFIRMED)
    with pytest.raises(ValueError):
        idem.advance(k, IdemState.EXECUTED)
    with pytest.raises(ValueError):
        idem.advance(k, IdemState.INTENT)
    assert idem.get(k).state is IdemState.CONFIRMED


def test_unknown_key(idem):
    assert idem.get("nope") is None
    with pytest.raises(KeyError):
        idem.advance("nope", IdemState.EXECUTED)


def test_concurrent_claims_one_winner(tmp_path, clock):  # I5
    path = tmp_path / "core.db"
    open_core_db(path).close()
    k = idem_key("CASE-B", ActionType.FREEZE, "ACCT-1001")
    n = 16
    barrier = threading.Barrier(n)
    results, errors = [], []

    def worker():
        c = open_core_db(path)
        try:
            barrier.wait()
            results.append(IdempotencyStore(c, clock).claim_intent(k, "p1", "CASE-B"))
        except Exception as e:  # pragma: no cover
            errors.append(e)
        finally:
            c.close()

    ts = [threading.Thread(target=worker) for _ in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors
    assert results.count(ClaimResult.CLAIMED) == 1
    assert results.count(ClaimResult.DUPLICATE) == n - 1
