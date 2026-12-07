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
