import pytest

from shield.core.events import EventType
from shield.core.models import Role, compute_order_hash
from shield.core.orders import PlanChoice, PlanLocked, PlanRejected, build_orders, validate_plan


def test_out_of_menu_role_rejected(policy):
    with pytest.raises(PlanRejected):
        validate_plan({"roles": ["fraud_oracle"], "days": 30}, policy)


def test_days_out_of_bounds(policy):
    with pytest.raises(PlanRejected):
        validate_plan({"roles": ["notes_reviewer"], "days": 91}, policy)


def test_duplicates_rejected_and_canonical_order(policy):
    with pytest.raises(PlanRejected):
        validate_plan({"roles": ["notes_reviewer", "notes_reviewer"], "days": 5}, policy)
    p = validate_plan({"roles": ["notes_reviewer", "transaction_analyst"], "days": 5}, policy)
    assert p.roles == (Role.TRANSACTION_ANALYST, Role.NOTES_REVIEWER)


def test_orders_forbid_all_writes(lp, case_b, clock):
    for o in build_orders(case_b, PlanChoice(roles=tuple(Role), days=30), lp, clock):
        assert "set_account_status" in o.forbidden_actions
        assert o.policy_hash == lp.policy_hash and o.order_hash == compute_order_hash(o)
        assert o.target_account == "ACCT-1001"
        assert (o.expires_at - o.issued_at).total_seconds() == lp.policy.order_ttl_seconds


def test_register_after_lock_denied_and_logged(order_registry, log, orders):
    order_registry.register("CASE-B", orders, "supervisor")
    order_registry.lock("CASE-B")
    assert order_registry.is_locked("CASE-B")
    with pytest.raises(PlanLocked):
        order_registry.register("CASE-B", orders[:1], "supervisor")
    assert log.entries(EventType.DENIAL)[-1].actor == "supervisor"
    o = orders[0]
    assert order_registry.lookup(o.order_id) == ("CASE-B", o.worker_role, o.order_hash)


def test_register_all_or_nothing(order_registry, log, orders, monkeypatch):
    real = log.append
    n = {"c": 0}

    def flaky(*a, **k):
        n["c"] += 1
        if n["c"] == 2:
            raise RuntimeError("boom")
        return real(*a, **k)

    monkeypatch.setattr(log, "append", flaky)
    with pytest.raises(RuntimeError):
        order_registry.register("CASE-B", orders, "supervisor")
    assert all(order_registry.lookup(o.order_id) is None for o in orders)


def test_lookback_days_first_class(lp, case_b, clock, order_factory):
    from pydantic import ValidationError

    from shield.core.models import WorkOrder

    for o in build_orders(case_b, PlanChoice(roles=tuple(Role), days=45), lp, clock):
        assert o.lookback_days == 45
        assert not any("look-back" in s for s in o.success_criteria)
    a, b = order_factory(lookback_days=30), order_factory(lookback_days=31)
    assert a.order_hash != b.order_hash
    for bad in (0, 91):
        with pytest.raises(ValidationError):
            order_factory(lookback_days=bad)
