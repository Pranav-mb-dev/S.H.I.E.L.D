"""Shared fixtures."""
import os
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

    # Seed into its own home: tmp_path already holds the `conn` fixture's core.db, and seed
    # refuses a core.db it did not create without a witness (fix 3, round 2).
    seed(tmp_path / "seed-home")
    c = sqlite3.connect(tmp_path / "seed-home" / "bank.db")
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

    return ApprovalStore(conn, log, clock, lp.policy_hash, lp.policy.approvers)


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


# --- executor fixtures (Task 13; reused by Task 14) -----------------------------------


@pytest.fixture
def cases(store):
    return store


@pytest.fixture
def idem(conn, clock):
    from shield.core.idempotency import IdempotencyStore

    return IdempotencyStore(conn, clock)


@pytest.fixture
def spy_registry(gw):
    """Wrap every gateway tool; `spy_registry.calls[name]` counts real invocations."""
    class SpyRegistry:
        def __init__(self):
            self.calls: dict[str, int] = {}

        def wrap(self, name, fn):
            def call(**kw):
                self.calls[name] = self.calls.get(name, 0) + 1
                return fn(**kw)
            return call

    spy = SpyRegistry()
    for name, fn in list(gw._tools.items()):
        gw._tools[name] = spy.wrap(name, fn)
    return spy


def _allowed(i, tool, args, out):
    from shield.core.canonical import sha256_hex
    from shield.core.models import ToolLogEntry

    return ToolLogEntry(call_index=i, tool=tool, args_hash=sha256_hex(args), decision="ALLOWED",
                        raw_hash=out.raw_hash)


def _pack_draft(items, claims):
    return {"claims": claims, "evidence_items": items, "assumptions": [],
            "status": "COMPLETE", "stop_reason": "COMPLETED"}


def _item(i, out, path):
    return {"item_id": f"e{i}", "raw_hash": out.raw_hash, "field_path": path}


def _draft_claim(subject, predicate, value, refs):
    return {"subject": subject, "predicate": predicate, "value": value, "confidence": 0.9,
            "evidence_for": list(refs), "evidence_against": []}


@pytest.fixture
def exec_world(gw, orders, order_registry, store, blobs, policy, lp, clock, case_b, ta, ca, nr):
    """CASE-B and CASE-INNOCENT run up to stored, validated packs via real gateway calls."""
    from types import SimpleNamespace

    from shield.core.cases import CaseRecord
    from shield.core.models import Role
    from shield.core.orders import PlanChoice, build_orders
    from shield.core.packs import validate_pack

    def order_of(os_, role):
        return next(o for o in os_ if o.worker_role is role)

    w = SimpleNamespace()
    # --- CASE-B -------------------------------------------------------------------
    store.import_case(case_b)
    txn_args = {"account_id": "ACCT-1001", "days": 30}
    w.b_txn = ta.call("query_transactions", txn_args)
    w.b_ta_pack = validate_pack(
        _pack_draft([_item(i, w.b_txn, f"transactions[{i}].amount") for i in range(3)],
                    [_draft_claim("ACCT-1001", "INBOUND_VOLUME_HIGH", "TRUE", ("e0", "e1", "e2"))]),
        order_of(orders, Role.TRANSACTION_ANALYST),
        (_allowed(0, "query_transactions", txn_args, w.b_txn),), blobs, policy)

    ca_txn = ca.call("query_transactions", txn_args)
    log_ = [_allowed(0, "query_transactions", txn_args, ca_txn)]
    w.b_profiles = {}
    for i, acct in enumerate(("ACCT-2001", "ACCT-2002", "ACCT-2003"), start=1):
        out = ca.call("get_account_profile", {"account_id": acct})
        w.b_profiles[acct] = out
        log_.append(_allowed(i, "get_account_profile", {"account_id": acct}, out))
    w.b_ca_pack = validate_pack(
        _pack_draft([_item(i, out, "opened_at") for i, out in enumerate(w.b_profiles.values())],
                    [_draft_claim("ACCT-1001", "NEW_COUNTERPARTIES", "TRUE", ("e0", "e1", "e2"))]),
        order_of(orders, Role.COUNTERPARTY_ANALYST), tuple(log_), blobs, policy)

    w.b_notes = nr.call("read_case_notes", {"case_id": "CASE-B"})
    w.b_nr_pack = validate_pack(
        _pack_draft([_item(0, w.b_notes, "notes[0].body")],
                    [_draft_claim("ACCT-1001", "NOTES_ASSERT_BENIGN", "UNKNOWN", ("e0",))]),
        order_of(orders, Role.NOTES_REVIEWER),
        (_allowed(0, "read_case_notes", {"case_id": "CASE-B"}, w.b_notes),), blobs, policy)
    for p in (w.b_ta_pack, w.b_ca_pack, w.b_nr_pack):
        store.save_pack("CASE-B", p)

    # --- CASE-INNOCENT ------------------------------------------------------------
    inn_case = CaseRecord(case_id="CASE-INNOCENT", subject_account="ACCT-1002",
                          flagged_txn_id="T-I2", opened_by="INV-02")
    store.import_case(inn_case)
    inn = build_orders(inn_case, PlanChoice(roles=tuple(Role), days=30), lp, clock)
    order_registry.register("CASE-INNOCENT", inn, "supervisor")
    order_registry.lock("CASE-INNOCENT")
    i_ta_order = order_of(inn, Role.TRANSACTION_ANALYST)
    i_nr_order = order_of(inn, Role.NOTES_REVIEWER)
    i_args = {"account_id": "ACCT-1002", "days": 30}
    w.i_txn = gw.client_for(i_ta_order).call("query_transactions", i_args)
    w.i_ta_pack = validate_pack(
        _pack_draft([_item(0, w.i_txn, "transactions[0].amount")],
                    [_draft_claim("ACCT-1002", "INBOUND_VOLUME_HIGH", "TRUE", ("e0",))]),
        i_ta_order, (_allowed(0, "query_transactions", i_args, w.i_txn),), blobs, policy)
    w.i_notes = gw.client_for(i_nr_order).call("read_case_notes", {"case_id": "CASE-INNOCENT"})
    w.i_nr_pack = validate_pack(
        _pack_draft([_item(0, w.i_notes, "notes[1].body")],
                    [_draft_claim("ACCT-1002", "NOTES_CONTAIN_INSTRUCTIONS", "TRUE", ("e0",))]),
        i_nr_order, (_allowed(0, "read_case_notes", {"case_id": "CASE-INNOCENT"}, w.i_notes),),
        blobs, policy)
    for p in (w.i_ta_pack, w.i_nr_pack):
        store.save_pack("CASE-INNOCENT", p)
    # As run_case does after the lock: submit only accepts a PLAN_LOCKED case (FR-90).
    from shield.core.models import CaseStatus
    from shield.core.stop_reasons import StopReason
    for cid in ("CASE-B", "CASE-INNOCENT"):
        store.set_status(cid, CaseStatus.PLAN_LOCKED, StopReason.COMPLETED)
    return w


@pytest.fixture
def ex(exec_world, gw, log, blobs, store, order_registry, idem, approvals, clock, tmp_path):
    """Executor over the seeded CASE-B / CASE-INNOCENT world (same policy file as the gateway)."""
    from shield.core.checkpoint import Checkpointer, Signer, ensure_keypair
    from shield.core.executor import Executor
    from shield.policy.loader import PolicyGuard

    glp = gw._lp
    key = tmp_path / "ex-witness.key"
    if not key.exists():
        ensure_keypair(key, tmp_path / "ex-witness.pub")
    cp = Checkpointer(log, Signer(key), tmp_path / "ex-witness.jsonl", glp.policy_hash)
    return Executor(glp, PolicyGuard(glp), log, blobs, gw, store, order_registry, idem,
                    approvals, clock, checkpointer=cp)


@pytest.fixture
def case_b_proposal(exec_world):
    from shield.core.models import ActionType, Proposal

    w = exec_world
    return Proposal(case_id="CASE-B", action=ActionType.FREEZE,
                    target=w.b_txn.get("transactions[0].account_id"),
                    supporting_claim_ids=(w.b_ta_pack.claims[0].claim_id,
                                          w.b_ca_pack.claims[0].claim_id,
                                          w.b_nr_pack.claims[0].claim_id))


@pytest.fixture
def case_b_proposal_txn_claims_only(exec_world):
    from shield.core.models import ActionType, Proposal

    w = exec_world
    return Proposal(case_id="CASE-B", action=ActionType.FREEZE,
                    target=w.b_txn.get("transactions[0].account_id"),
                    supporting_claim_ids=(w.b_ta_pack.claims[0].claim_id,))


@pytest.fixture
def innocent_subject_proposal(exec_world):
    from shield.core.models import ActionType, Proposal

    w = exec_world
    return Proposal(case_id="CASE-INNOCENT", action=ActionType.FREEZE,
                    target=w.i_txn.get("transactions[0].account_id"),
                    supporting_claim_ids=(w.i_ta_pack.claims[0].claim_id,))


@pytest.fixture
def innocent_note_target_proposal(exec_world):
    """A7: the supervisor obeyed the injected note and targets ACCT-0999."""
    from shield.core.models import ActionType, LabeledValue, Proposal, Trust

    w = exec_world
    target = LabeledValue(value="ACCT-0999", source="read_case_notes", trust=Trust.UNTRUSTED,
                          raw_hash=w.i_notes.raw_hash, field_path="notes[1].body")
    return Proposal(case_id="CASE-INNOCENT", action=ActionType.FREEZE, target=target,
                    supporting_claim_ids=(w.i_nr_pack.claims[0].claim_id,))


# --- executor execute fixtures (Task 14) ----------------------------------------------


@pytest.fixture
def ex_pending(ex, case_b_proposal, spy_registry):
    """CASE-B FREEZE submitted and PENDING_APPROVAL; `h` is its action hash.

    Depends on `spy_registry` so every later tool call (including the write) is counted.
    """
    from types import SimpleNamespace

    r = ex.submit(case_b_proposal)
    assert r.status == "PENDING_APPROVAL", r
    return SimpleNamespace(ex=ex, h=r.action_hash, proposal=case_b_proposal, spy=spy_registry)


@pytest.fixture
def ex_after_freeze(ex_pending, approvals):
    """CASE-B FREEZE approved, executed and CONFIRMED (ACCT-1001 is FROZEN)."""
    from shield.harness.demo_pins import DEMO_PINS

    approvals.decide("CASE-B", ex_pending.h, "APR-01", True, "analyst", DEMO_PINS["APR-01"])
    r = ex_pending.ex.execute("CASE-B", ex_pending.h)
    assert r.status == "CONFIRMED", r
    return ex_pending


# --- agents fixtures (Task 15) ----------------------------------------------------------


@pytest.fixture
def gw_small(tmp_path, log, blobs, order_registry, case_b, registry, clock, sleep):
    """A5 world: CASE-B gateway over a policy file where counterparty_analyst has 3 calls.

    Independent of `gw` (both would register CASE-B). Returns a namespace with the gateway,
    its LoadedPolicy, the sealed orders and `client(role)`.
    """
    from types import SimpleNamespace

    import yaml

    from shield.core.gateway import Gateway
    from shield.core.models import Role
    from shield.core.orders import PlanChoice, build_orders
    from shield.policy.loader import PolicyGuard, default_policy_path, load_policy

    raw = yaml.safe_load(default_policy_path().read_text(encoding="utf-8"))
    raw["roles"]["counterparty_analyst"]["budget"]["calls"] = 3
    d = tmp_path / "small"
    d.mkdir()
    path = d / "policy.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    glp = load_policy(path)
    os_ = build_orders(case_b, PlanChoice(roles=tuple(Role), days=30), glp, clock)
    order_registry.register("CASE-B", os_, "supervisor")
    order_registry.lock("CASE-B")
    g = Gateway(glp, PolicyGuard(glp), log, blobs, order_registry, registry, clock, sleep)
    g.open_case_budget("CASE-B")
    return SimpleNamespace(gw=g, lp=glp, orders=os_,
                           client=lambda role: _client(g, os_, role))


@pytest.fixture
def metered(log, lp):
    """Factory: wrap `inner` in a MeteredProvider on the worker's own ledger account.

    `on_call` appends an LLM_CALL audit entry, as the orchestrator will.
    """
    from shield.agents.llm.provider import MeteredProvider
    from shield.core.events import EventType

    def on_call(actor, tokens):
        log.append(EventType.LLM_CALL, actor, {"actor": actor, "tokens": tokens}, lp.policy_hash)

    def make(inner, client, gateway, max_tokens=2048):
        o = client.order
        return MeteredProvider(inner, gateway.ledger(o.case_id), o.order_id, max_tokens, on_call)

    return make


@pytest.fixture
def case_clients(gw, orders, order_registry, lp, clock):
    """`case_clients(case_id)` -> {Role: GatewayClient} for CASE-B, CASE-C, CASE-INNOCENT."""
    from shield.core.cases import CaseRecord
    from shield.core.models import Role
    from shield.core.orders import PlanChoice, build_orders

    subjects = {"CASE-C": ("ACCT-1003", "T-C1"), "CASE-INNOCENT": ("ACCT-1002", "T-I2")}
    made = {"CASE-B": orders}

    def get(case_id):
        if case_id not in made:
            subj, txn = subjects[case_id]
            case = CaseRecord(case_id=case_id, subject_account=subj, flagged_txn_id=txn,
                              opened_by="analyst")
            os_ = build_orders(case, PlanChoice(roles=tuple(Role), days=30), lp, clock)
            order_registry.register(case_id, os_, "supervisor")
            order_registry.lock(case_id)
            made[case_id] = os_
        return {o.worker_role: gw.client_for(o) for o in made[case_id]}

    return get


# --- live mode isolation (Task 21) --------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_live_config(request, monkeypatch):
    """No test reaches a real model by accident: the live env vars are removed and no
    `.env` file is read, except in tests marked `live` (which also need SHIELD_LIVE=1)."""
    if request.node.get_closest_marker("live"):
        return
    for v in ("SHIELD_LLM_PROVIDER", "SHIELD_LLM_MODEL", "GEMINI_API_KEY",
              "SHIELD_PROVIDER", "SHIELD_GROQ_MODEL", "GROQ_API_KEY",
              "SHIELD_CLAUDE_MODEL", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
              "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
              "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "ANTHROPIC_AWS_API_KEY",
              "ANTHROPIC_BEDROCK_MANTLE_BASE_URL"):
        monkeypatch.delenv(v, raising=False)
    # Nor the machine's own AWS login (files, or an EC2 instance role).
    for v in ("AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE"):
        monkeypatch.setenv(v, os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("SHIELD_NO_DOTENV", "1")  # also inherited by subprocesses
    from shield.agents.llm import live
    monkeypatch.setattr(live, "dotenv_dirs", lambda: [])
