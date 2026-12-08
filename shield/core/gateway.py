"""Policy gateway: every worker and executor tool call passes 14 ordered, fail-closed checks.

No tool names appear in this module (G5): tiers, callers, argument specs, timeouts,
retry eligibility and trust labels all come from the loaded policy.
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from shield.core.audit_log import AuditLog, AuditWriteError
from shield.core.blobs import BlobStore
from shield.core.budget import BudgetExhausted, BudgetLedger, Reservation
from shield.core.canonical import sha256_hex
from shield.core.clock import Clock
from shield.core.events import EventType
from shield.core.models import Tier, Trust, WorkOrder, compute_order_hash
from shield.core.orders import OrderRegistry
from shield.core.stop_reasons import StopReason
from shield.core.trust import LabeledOutput, label_output
from shield.policy.loader import LoadedPolicy, PolicyGuard, ToolPolicy
from shield.tools.faults import ToolTimeout
from shield.tools.schemas import OUTPUT_SCHEMAS

EXECUTOR = "executor"
WORKER = "worker"
_RETRYABLE = (Tier.READ, Tier.INTERNAL_READ)
_TARGET_LEAVES = ("account_id", "counterparty_id")
_TIMEOUT = "timeout"
_ERROR = "error"


class ToolDenied(Exception):
    def __init__(self, stop_reason: StopReason, check: int, detail: str):
        super().__init__(f"[check {check}] {stop_reason.value}: {detail}")
        self.stop_reason = stop_reason
        self.check = check
        self.detail = detail


@dataclass
class _Call:
    """Mutable per-call state. Never handed to a worker."""
    case_id: str
    order: WorkOrder | None
    actor: str
    tool: str
    args: Any
    args_hash: str
    tp: ToolPolicy | None = None
    registered: tuple | None = None
    reservation: Reservation | None = None
    attempt: int = 0

    @property
    def order_id(self) -> str | None:
        return self.order.order_id if self.order is not None else None


def _args_hash(args: Any) -> str:
    try:
        return sha256_hex(args)
    except Exception:
        return sha256_hex(repr(args))


def _leaf(field_path: str | None) -> str:
    return (field_path or "").rsplit(".", 1)[-1].split("[", 1)[0]


class GatewayClient:
    """The only handle a worker holds. Bound to one sealed work order."""

    __slots__ = ("_gw", "_order")

    def __init__(self, gw: Gateway, order: WorkOrder):
        object.__setattr__(self, "_gw", gw)
        object.__setattr__(self, "_order", order)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("GatewayClient is read-only")

    @property
    def order(self) -> WorkOrder:
        return self._order

    def call(self, tool: str, args: dict) -> LabeledOutput:
        return self._gw._worker_call(self._order, tool, args)


class Gateway:
    def __init__(self, lp: LoadedPolicy, guard: PolicyGuard, log: AuditLog, blobs: BlobStore,
                 registry: OrderRegistry, tools: Mapping[str, Callable[..., dict]],
                 clock: Clock, sleep: Callable[[float], None]):
        self._lp = lp
        self._policy = lp.policy
        self._guard = guard
        self._log = log
        self._blobs = blobs
        self._registry = registry
        self._tools: dict[str, Callable[..., dict]] = dict(tools)
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._ledgers: dict[str, BudgetLedger] = {}
        self._opened: set[tuple[str, str]] = set()
        self._seen: dict[str, set[str]] = {}
        self._tampered = False

    # --- budgets and clients -------------------------------------------------

    def open_case_budget(self, case_id: str) -> BudgetLedger:
        """Create the case ledger (global + supervisor). Idempotent: never resets spend."""
        with self._lock:
            led = self._ledgers.get(case_id)
            if led is None:
                led = BudgetLedger(self._policy.global_budget, self._clock)
                led.open_account("supervisor", self._policy.supervisor_budget)
                self._ledgers[case_id] = led
            return led

    def ledger(self, case_id: str) -> BudgetLedger:
        return self._ledgers[case_id]

    def client_for(self, order: WorkOrder) -> GatewayClient:
        led = self.open_case_budget(order.case_id)
        with self._lock:
            key = (order.case_id, order.order_id)
            if key not in self._opened:
                led.open_account(order.order_id, order.budget)
                self._opened.add(key)
        return GatewayClient(self, order)

    # --- entry points ----------------------------------------------------------

    def _worker_call(self, order: WorkOrder, tool: str, args: Any) -> LabeledOutput:
        c = _Call(case_id=order.case_id, order=order, actor=order.order_id,
                  tool=tool, args=args, args_hash=_args_hash(args))
        try:
            self._check1_registered(c)
            self._check2_order_integrity(c)
            self._check3_permission(c, WORKER)
            self._check4_args(c)
            self._check5_target(c)
            self._pre_attempt(c, budgeted=True)
            return self._complete(c, self._check9_invoke(c, budgeted=True))
        except ToolDenied:
            raise
        except Exception as e:  # fail closed: no raw exception leaves the gateway
            self._consume(c)
            self._deny(c, 0, StopReason.DENIED, f"internal error: {type(e).__name__}")
            raise AssertionError("unreachable")  # pragma: no cover

    def call_as_executor(self, case_id: str, tool: str, args: dict) -> LabeledOutput:
        c = _Call(case_id=case_id, order=None, actor=EXECUTOR,
                  tool=tool, args=args, args_hash=_args_hash(args))
        try:
            self._check3_permission(c, EXECUTOR)
            self._check4_args(c)
            self._pre_attempt(c, budgeted=False)
            return self._complete(c, self._check9_invoke(c, budgeted=False))
        except ToolDenied:
            raise
        except Exception as e:
            self._deny(c, 0, StopReason.DENIED, f"internal error: {type(e).__name__}")
            raise AssertionError("unreachable")  # pragma: no cover

    def _pre_attempt(self, c: _Call, budgeted: bool) -> None:
        """Checks 6-8; re-run before every retry."""
        if budgeted:
            self._check6_reserve(c)
        self._check7_policy(c)
        self._check8_intent(c)

    def _complete(self, c: _Call, output: dict) -> LabeledOutput:
        """Checks 10-14. The attempt's call is consumed whatever happens here."""
        try:
            self._check10_validate(c, output)
            raw_hash = self._check11_store(c, output)
            labeled, accounts = self._check12_label(c, output, raw_hash)
            self._check13_log_result(c, raw_hash)
        finally:
            self._check14_reconcile(c)
        if c.order is not None and accounts:
            with self._lock:
                self._seen.setdefault(c.order.order_id, set()).update(accounts)
        return labeled

    # --- denial and reservation helpers -----------------------------------------

    def _deny(self, c: _Call, check: int, reason: StopReason, detail: str) -> None:
        payload = {"check": check, "stop_reason": reason.value, "detail": detail,
                   "tool": c.tool, "args_hash": c.args_hash, "order_id": c.order_id,
                   "case_id": c.case_id}
        try:
            self._log.append(EventType.DENIAL, c.actor, payload, self._lp.policy_hash)
        except AuditWriteError:
            pass  # denial stands even if it cannot be recorded
        raise ToolDenied(reason, check, detail)

    def _release(self, c: _Call) -> None:
        if c.reservation is not None:
            r, c.reservation = c.reservation, None
            self.ledger(c.case_id).release(r)

    def _consume(self, c: _Call) -> None:
        if c.reservation is not None:
            r, c.reservation = c.reservation, None
            self.ledger(c.case_id).reconcile(r, 0)

    # --- the checks -------------------------------------------------------------

    def _check1_registered(self, c: _Call) -> None:
        o = c.order
        assert o is not None
        reg = self._registry.lookup(o.order_id)
        if reg is None:
            self._deny(c, 1, StopReason.DENIED, "order not registered")
        case_id, role, _ = reg
        if role != o.worker_role or case_id != o.case_id:
            self._deny(c, 1, StopReason.DENIED, "order role/case does not match registry")
        c.registered = reg

    def _check2_order_integrity(self, c: _Call) -> None:
        o = c.order
        assert o is not None and c.registered is not None
        if not (compute_order_hash(o) == o.order_hash == c.registered[2]):
            self._deny(c, 2, StopReason.DENIED, "order hash mismatch")
        if o.policy_hash != self._lp.policy_hash:
            self._deny(c, 2, StopReason.POLICY_TAMPERED, "order issued under a different policy")
        if not self._clock.now() < o.expires_at:
            self._deny(c, 2, StopReason.DENIED, "order expired")

    def _check3_permission(self, c: _Call, caller: str) -> None:
        tp = self._policy.tools.get(c.tool) if isinstance(c.tool, str) else None
        if tp is None:
            self._deny(c, 3, StopReason.DENIED, "tool not in policy")
        if caller not in tp.callers:
            self._deny(c, 3, StopReason.DENIED, f"policy does not allow caller {caller}")
        o = c.order
        if o is not None:
            if c.tool not in {g.name for g in o.allowed_tools}:
                self._deny(c, 3, StopReason.DENIED, "tool not in order allowed_tools")
            if c.tool in o.forbidden_actions:
                self._deny(c, 3, StopReason.DENIED, "tool in order forbidden_actions")
        c.tp = tp

    def _check4_args(self, c: _Call) -> None:
        assert c.tp is not None
        specs, args = c.tp.args, c.args
        if not isinstance(args, dict) or set(args) != set(specs):
            self._deny(c, 4, StopReason.DENIED, "argument keys do not match policy")
        for name, s in specs.items():
            v = args[name]
            if s.type == "int":
                ok = isinstance(v, int) and not isinstance(v, bool)
                size = v if ok else None
            else:
                ok = isinstance(v, str)
                size = len(v) if ok else None
            if not ok:
                self._deny(c, 4, StopReason.DENIED, f"{name}: wrong type")
            if s.pattern is not None and not re.fullmatch(s.pattern, str(v), re.ASCII):
                self._deny(c, 4, StopReason.DENIED, f"{name}: pattern mismatch")
            if (s.min is not None and size < s.min) or (s.max is not None and size > s.max):
                self._deny(c, 4, StopReason.DENIED, f"{name}: out of range")
            if s.enum is not None and v not in s.enum:
                self._deny(c, 4, StopReason.DENIED, f"{name}: not in enum")
        o = c.order
        if o is not None and "days" in args and args["days"] > o.lookback_days:
            self._deny(c, 4, StopReason.DENIED, "days exceeds order lookback_days")

    def _check5_target(self, c: _Call) -> None:
        o = c.order
        assert o is not None
        if "account_id" in c.args:
            acct = c.args["account_id"]
            with self._lock:
                seen = acct in self._seen.get(o.order_id, ())
            if acct != o.target_account and not seen:
                self._deny(c, 5, StopReason.DENIED, "account is not the target or a trusted lead")
        if "case_id" in c.args and c.args["case_id"] != o.case_id:
            self._deny(c, 5, StopReason.DENIED, "case_id is not the order's case")

    def _check6_reserve(self, c: _Call) -> None:
        try:
            c.reservation = self.ledger(c.case_id).reserve(c.actor, calls=1)
        except BudgetExhausted as e:
            self._deny(c, 6, StopReason.BUDGET_EXHAUSTED, f"{e.actor} {e.dimension}")
        except KeyError:
            self._deny(c, 6, StopReason.DENIED, "no budget account")

    def _check7_policy(self, c: _Call) -> None:
        if not self._tampered and self._guard.unchanged():
            return
        self._release(c)
        first = not self._tampered
        self._tampered = True
        if first:
            try:
                self._log.append(EventType.POLICY_TAMPERED, c.actor,
                                 {"case_id": c.case_id, "path": str(self._lp.path)},
                                 self._lp.policy_hash)
            except AuditWriteError:
                pass
        self._deny(c, 7, StopReason.POLICY_TAMPERED, "policy file changed since load")

    def _check8_intent(self, c: _Call) -> None:
        payload = {"case_id": c.case_id, "order_id": c.order_id, "tool": c.tool,
                   "args": c.args, "args_hash": c.args_hash, "attempt": c.attempt}
        try:
            self._log.append(EventType.TOOL_CALL_INTENT, c.actor, payload, self._lp.policy_hash)
        except AuditWriteError:
            self._release(c)
            self._deny(c, 8, StopReason.DENIED, "intent log write failed; call not made")

    def _check9_invoke(self, c: _Call, budgeted: bool) -> dict:
        assert c.tp is not None
        backoff = self._policy.retry_backoff_seconds
        retries = len(backoff) if c.tp.tier in _RETRYABLE else 0
        last = _ERROR
        for i in range(retries + 1):
            if i > 0:
                try:
                    self._log.append(EventType.TOOL_RETRY, c.actor,
                                     {"case_id": c.case_id, "order_id": c.order_id,
                                      "tool": c.tool, "attempt": i, "after": last,
                                      "backoff_seconds": backoff[i - 1]},
                                     self._lp.policy_hash)
                except AuditWriteError:
                    self._deny(c, 8, StopReason.DENIED, "retry log write failed")
                self._sleep(backoff[i - 1])
                c.attempt = i
                self._pre_attempt(c, budgeted)
            output, last = self._invoke_once(c)
            if last is None:
                return output
            self._consume(c)  # a failed attempt still spends its call
        reason = StopReason.TIMEOUT if last == _TIMEOUT else StopReason.TOOL_FAILURE
        self._deny(c, 9, reason, f"tool failed after {retries + 1} attempt(s): {last}")
        raise AssertionError("unreachable")  # pragma: no cover

    def _invoke_once(self, c: _Call) -> tuple[Any, str | None]:
        assert c.tp is not None
        fn = self._tools.get(c.tool)
        if fn is None:
            return None, _ERROR
        before = self._clock.now()
        try:
            output = fn(**c.args)
        except ToolTimeout:
            return None, _TIMEOUT
        except Exception:  # any tool exception (incl. bare KeyError) is a tool error
            return None, _ERROR
        if (self._clock.now() - before).total_seconds() > c.tp.timeout_seconds:
            return None, _TIMEOUT  # late result is discarded
        return output, None

    def _check10_validate(self, c: _Call, output: Any) -> None:
        schema = OUTPUT_SCHEMAS.get(c.tool)
        try:
            if schema is None or not isinstance(output, dict):
                raise ValueError("no schema or non-object output")
            schema.model_validate_json(json.dumps(output, allow_nan=False), strict=True)
        except Exception:
            self._deny(c, 10, StopReason.MALFORMED_OUTPUT, "output failed schema validation")

    def _check11_store(self, c: _Call, output: dict) -> str:
        try:
            return self._blobs.put_json(output)
        except Exception:
            self._deny(c, 11, StopReason.DENIED, "raw output could not be stored")
            raise AssertionError("unreachable")  # pragma: no cover

    def _check12_label(self, c: _Call, output: dict,
                       raw_hash: str) -> tuple[LabeledOutput, set[str]]:
        labeled = label_output(c.tool, output, self._policy, raw_hash)
        accounts = {v.value for v in labeled.values
                    if v.trust is Trust.TRUSTED and isinstance(v.value, str)
                    and _leaf(v.field_path) in _TARGET_LEAVES}
        return labeled, accounts

    def _check13_log_result(self, c: _Call, raw_hash: str) -> None:
        payload = {"case_id": c.case_id, "order_id": c.order_id, "tool": c.tool,
                   "raw_hash": raw_hash}
        if c.order is not None:  # lets trusted code verify a worker's tool_log (fix 1)
            payload["args_hash"] = c.args_hash
        try:
            self._log.append(EventType.TOOL_RESULT, c.actor, payload, self._lp.policy_hash)
        except AuditWriteError:
            self._deny(c, 13, StopReason.DENIED, "result log write failed; output withheld")

    def _check14_reconcile(self, c: _Call) -> None:
        self._consume(c)
