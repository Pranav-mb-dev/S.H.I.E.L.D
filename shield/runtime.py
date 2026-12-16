"""Runtime wiring (glue): one object holding every component over a seeded home directory.

Glue may import both the trusted core / tools and the untrusted agents layer.
Clocks (decision 12): `SystemClock()` unless one is injected; the mock bank always sees
`SEED_NOW`. Stub mode records backoff sleeps without waiting; live mode really sleeps.
"""
from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from shield.agents.llm import LLMProvider, StubBehaviour, make_provider
from shield.core.approval import ApprovalStore
from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.cases import CaseStore
from shield.core.checkpoint import WITNESS_FILE, Checkpointer, Signer, private_key_path
from shield.core.clock import Clock, RecordingSleep, SystemClock
from shield.core.db import open_core_db
from shield.core.executor import Executor
from shield.core.gateway import Gateway
from shield.core.idempotency import IdempotencyStore
from shield.core.orders import OrderRegistry
from shield.data.seed import SEED_NOW
from shield.policy.loader import LoadedPolicy, PolicyGuard, load_policy
from shield.tools.bank import BankTools
from shield.tools.faults import FaultPlan, build_registry

NOT_SEEDED = "not seeded: run `shield seed`"
_REQUIRED = ("core.db", "bank.db", "policy.yaml")


@dataclass
class Runtime:
    home: Path
    lp: LoadedPolicy
    guard: PolicyGuard
    conn: sqlite3.Connection
    bank_conn: sqlite3.Connection
    blobs: BlobStore
    log: AuditLog
    registry: OrderRegistry
    cases: CaseStore
    idem: IdempotencyStore
    approvals: ApprovalStore
    gateway: Gateway
    executor: Executor
    checkpointer: Checkpointer
    faults: FaultPlan
    clock: Clock
    sleep: Callable[[float], None]
    provider_factory: Callable[[], LLMProvider]

    def close(self) -> None:
        for c in (self.conn, self.bank_conn):
            try:
                c.close()
            except Exception:
                pass


def build_runtime(home: Path, *, mode: Literal["stub", "live"] = "stub",
                  behaviour: StubBehaviour = StubBehaviour(), faults: FaultPlan | None = None,
                  clock: Clock | None = None, provider: str | None = None) -> Runtime:
    home = Path(home)
    if any(not (home / n).is_file() for n in _REQUIRED):
        raise RuntimeError(NOT_SEEDED)
    lp = load_policy(home / "policy.yaml")
    threshold = lp.policy.actions["freeze"].threshold

    def provider_factory() -> LLMProvider:
        return make_provider(mode, threshold=threshold, behaviour=behaviour,
                             provider=provider)

    provider_factory()  # fail fast on an unavailable provider (e.g. live, not built yet)

    clock = clock if clock is not None else SystemClock()
    sleep: Callable[[float], None] = RecordingSleep() if mode == "stub" else time.sleep
    faults = faults if faults is not None else FaultPlan()

    conn = open_core_db(home / "core.db")
    bank_conn = sqlite3.connect(home / "bank.db")
    blobs = BlobStore(conn)
    log = AuditLog(conn, blobs, clock)
    guard = PolicyGuard(lp)
    registry = OrderRegistry(conn, log, lp.policy_hash)
    cases = CaseStore(conn, log, lp.policy_hash)
    idem = IdempotencyStore(conn, clock)
    approvals = ApprovalStore(conn, log, clock, lp.policy_hash, lp.policy.approvers)
    tools = build_registry(BankTools(bank_conn, now=SEED_NOW), faults, clock, sleep)
    gateway = Gateway(lp, guard, log, blobs, registry, tools, clock, sleep)
    # Signed checkpoints (FR-14). The private key is read only when a checkpoint is
    # written, so verification (public key only) works without it.
    checkpointer = Checkpointer(log, Signer(private_key_path(home)), home / WITNESS_FILE,
                                lp.policy_hash)
    executor = Executor(lp, guard, log, blobs, gateway, cases, registry, idem, approvals, clock,
                        checkpointer=checkpointer)
    return Runtime(home=home, lp=lp, guard=guard, conn=conn, bank_conn=bank_conn, blobs=blobs,
                   log=log, registry=registry, cases=cases, idem=idem, approvals=approvals,
                   gateway=gateway, executor=executor, checkpointer=checkpointer, faults=faults,
                   clock=clock, sleep=sleep,
                   provider_factory=provider_factory)
