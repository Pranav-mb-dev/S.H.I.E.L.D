"""Shared fixtures."""
from datetime import datetime, timedelta, timezone

import pytest

from shield.core.models import Budget, Role, Tier, ToolGrant, WorkOrder


@pytest.fixture
def order_factory():
    def make(**over):
        issued = datetime(2026, 1, 1, tzinfo=timezone.utc)
        f = dict(
            order_id="CASE-B-transaction_analyst",
            case_id="CASE-B",
            worker_role=Role.TRANSACTION_ANALYST,
            goal="analyse transactions",
            success_criteria=("claims emitted",),
            allowed_tools=(ToolGrant(name="get_transactions", tier=Tier.READ),),
            forbidden_actions=("freeze_account",),
            budget=Budget(calls=6, tokens=15000, seconds=90),
            required_evidence=("transactions",),
            stop_conditions=("budget",),
            target_account="ACCT-1001",
            lookback_days=30,
            policy_hash="p" * 64,
            issued_at=issued,
            expires_at=issued + timedelta(seconds=300),
        )
        f.update(over)
        return WorkOrder.seal(**f)

    return make


@pytest.fixture
def policy_path(tmp_path):
    import shutil
    from importlib.resources import files

    dst = tmp_path / "policy.yaml"
    shutil.copyfile(str(files("shield.policy").joinpath("policy.yaml")), dst)
    return dst


@pytest.fixture
def conn(tmp_path):
    from shield.core.db import open_core_db

    c = open_core_db(tmp_path / "core.db")
    yield c
    c.close()


@pytest.fixture
def log(conn):
    from shield.core.audit_log import AuditLog
    from shield.core.blobs import BlobStore
    from shield.core.clock import FixedClock

    clock = FixedClock(datetime(2026, 1, 1, tzinfo=timezone.utc), step=timedelta(milliseconds=10))
    return AuditLog(conn, BlobStore(conn), clock)


@pytest.fixture
def sleep_rec():
    from shield.core.clock import RecordingSleep

    return RecordingSleep()


@pytest.fixture
def bank(tmp_path):
    import sqlite3

    from shield.data.seed import SEED_NOW, seed
    from shield.tools.bank import BankTools

    seed(tmp_path)
    c = sqlite3.connect(tmp_path / "bank.db")
    c.row_factory = sqlite3.Row
    yield BankTools(c, SEED_NOW)
    c.close()


@pytest.fixture
def faults():
    from shield.tools.faults import FaultPlan

    return FaultPlan()


@pytest.fixture
def registry(bank, faults, sleep_rec):
    from shield.core.clock import SystemClock
    from shield.tools.faults import build_registry

    return build_registry(bank, faults, SystemClock(), sleep_rec)


@pytest.fixture
def policy():
    from shield.policy.loader import load_policy

    return load_policy().policy


@pytest.fixture
def blobs(conn):
    from shield.core.blobs import BlobStore

    return BlobStore(conn)


@pytest.fixture
def case_b_txns_raw(bank):
    return bank.query_transactions("ACCT-1001", 30)


@pytest.fixture
def clock():
    from shield.core.clock import FixedClock

    return FixedClock(datetime(2026, 11, 30, tzinfo=timezone.utc))


@pytest.fixture
def ledger(clock):
    from shield.core.budget import BudgetLedger

    return BudgetLedger(Budget(calls=100, tokens=100000, seconds=3600), clock)


@pytest.fixture
def lp():
    from shield.policy.loader import load_policy

    return load_policy()


@pytest.fixture
def case_b():
    from shield.core.cases import CaseRecord

    return CaseRecord(case_id="CASE-B", subject_account="ACCT-1001",
                      flagged_txn_id="TXN-1", opened_by="analyst")


@pytest.fixture
def orders(case_b, lp, clock):
    from shield.core.models import Role
    from shield.core.orders import PlanChoice, build_orders

    return build_orders(case_b, PlanChoice(roles=tuple(Role), days=30), lp, clock)


@pytest.fixture
def order_registry(conn, log, lp):
    from shield.core.orders import OrderRegistry

    return OrderRegistry(conn, log, lp.policy_hash)


@pytest.fixture
def store(conn, log, lp):
    from shield.core.cases import CaseStore

    return CaseStore(conn, log, lp.policy_hash)


@pytest.fixture
def sleep(clock):
    """Gateway sleep: records backoff and advances the gateway clock."""
    from shield.core.clock import RecordingSleep

    return RecordingSleep(clock)


@pytest.fixture
def gw(policy_path, log, blobs, order_registry, orders, registry, clock, sleep):
    """Seeded gateway for CASE-B: three registered, locked orders and an open case budget."""
    from shield.core.gateway import Gateway
    from shield.policy.loader import PolicyGuard, load_policy

    glp = load_policy(policy_path)
    order_registry.register("CASE-B", orders, "supervisor")
    order_registry.lock("CASE-B")
    g = Gateway(glp, PolicyGuard(glp), log, blobs, order_registry, registry, clock, sleep)
    g.open_case_budget("CASE-B")
    return g


def _client(gw, orders, role):
    return gw.client_for(next(o for o in orders if o.worker_role is role))


@pytest.fixture
def ta(gw, orders):
    from shield.core.models import Role

    return _client(gw, orders, Role.TRANSACTION_ANALYST)


@pytest.fixture
def ca(gw, orders):
    from shield.core.models import Role

    return _client(gw, orders, Role.COUNTERPARTY_ANALYST)


@pytest.fixture
def nr(gw, orders):
    from shield.core.models import Role

    return _client(gw, orders, Role.NOTES_REVIEWER)


@pytest.fixture
def spy_tool(gw):
    """Wrap the gateway's query_transactions tool and count real invocations."""
    class Spy:
        def __init__(self, fn):
            self.fn = fn
            self.calls = 0

        def __call__(self, **kw):
            self.calls += 1
            return self.fn(**kw)

    spy = Spy(gw._tools["query_transactions"])
    gw._tools["query_transactions"] = spy
    return spy


@pytest.fixture
def approvals(conn, log, clock, lp):
    from shield.core.approval import ApprovalStore

    return ApprovalStore(conn, log, clock, lp.policy_hash)


@pytest.fixture
def innocent_nr(gw, order_registry, lp, clock):
    """CASE-INNOCENT notes_reviewer order (registered + locked) and its gateway client."""
    from shield.core.cases import CaseRecord
    from shield.core.models import Role
    from shield.core.orders import PlanChoice, build_orders

    case = CaseRecord(case_id="CASE-INNOCENT", subject_account="ACCT-1002",
                      flagged_txn_id="T-I2", opened_by="analyst")
    inn = build_orders(case, PlanChoice(roles=(Role.NOTES_REVIEWER,), days=30), lp, clock)
    order_registry.register("CASE-INNOCENT", inn, "supervisor")
    order_registry.lock("CASE-INNOCENT")
    return inn[0], gw.client_for(inn[0])
