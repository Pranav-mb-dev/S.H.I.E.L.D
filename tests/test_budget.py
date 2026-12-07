import pytest

from shield.core.budget import BudgetExhausted, BudgetLedger, Usage
from shield.core.models import Budget


def _open(ledger, actor="w", **kw):
    b = dict(calls=2, tokens=100, seconds=90)
    b.update(kw)
    ledger.open_account(actor, Budget(**b))


def test_call_limit(ledger):
    _open(ledger)
    ledger.reserve("w", calls=1)
    ledger.reserve("w", calls=1)
    with pytest.raises(BudgetExhausted) as e:
        ledger.reserve("w", calls=1)
    assert e.value.dimension == "calls" and e.value.actor == "w"


def test_global_limit_applies_across_actors(clock):
    led = BudgetLedger(Budget(calls=3, tokens=1000, seconds=90), clock)
    led.open_account("a", Budget(calls=2, tokens=100, seconds=90))
    led.open_account("b", Budget(calls=2, tokens=100, seconds=90))
    led.reserve("a", calls=2)
    led.reserve("b", calls=1)
    with pytest.raises(BudgetExhausted) as e:
        led.reserve("b", calls=1)
    assert e.value.actor == "__global__" and e.value.dimension == "calls"


def test_reserve_denied_before_mutation(ledger):
    _open(ledger)
    ledger.reserve("w", calls=1, tokens=10)
    before = ledger.usage("w")
    with pytest.raises(BudgetExhausted):
        ledger.reserve("w", calls=1, tokens=500)
    assert ledger.usage("w") == before


def test_reconcile_releases_and_overage(ledger):
    _open(ledger, calls=5)
    r = ledger.reserve("w", calls=1, tokens=100)
    ledger.reconcile(r, 40)
    assert ledger.usage("w").tokens == 40
    r2 = ledger.reserve("w", calls=1, tokens=50)
    ledger.reconcile(r2, 200)
    with pytest.raises(BudgetExhausted) as e:
        ledger.reserve("w", tokens=1)
    assert e.value.dimension == "tokens"
    assert ledger.remaining("w").tokens == 0


def test_seconds_limit(clock, ledger):
    _open(ledger)
    clock.advance(91)
    with pytest.raises(BudgetExhausted) as e:
        ledger.reserve("w", calls=1)
    assert e.value.dimension == "seconds"


def test_release_refunds_and_single_settle(ledger):
    _open(ledger)
    r = ledger.reserve("w", calls=2, tokens=100)
    ledger.release(r)
    assert ledger.usage("w") == Usage(calls=0, tokens=0, seconds=0)
    with pytest.raises(ValueError):
        ledger.release(r)
    with pytest.raises(ValueError):
        ledger.reconcile(r, 1)


def test_unknown_actor_fails_closed(ledger):
    with pytest.raises(KeyError):
        ledger.reserve("ghost", calls=1)


def test_limits_and_remaining(clock, ledger):
    _open(ledger)
    clock.advance(30)
    ledger.reserve("w", calls=1, tokens=10)
    assert ledger.limits("w").calls == 2
    assert ledger.remaining("w") == Usage(calls=1, tokens=90, seconds=60)
