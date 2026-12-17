"""Runs behind the web page: one seeded home and one owning thread per run.

SQLite connections belong to the thread that opened them, so each run has a single worker
thread that builds the runtime, executes `run_case`, and then serves later jobs (approve,
verify) from a queue. Every audit-log entry is copied into an event list as it is written;
the page polls that list. Observing never changes the run: the hook swallows its own errors.
"""
from __future__ import annotations

import os
import queue
import secrets
import shutil
import tempfile
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, Callable

from shield.agents.llm.stub import StubBehaviour
from shield.core.approval import ApprovalError
from shield.core.checkpoint import PUBLIC_KEY_FILE, WITNESS_FILE, verify_with_witness
from shield.core.events import EventType
from shield.core.models import CaseStatus
from shield.core.stop_reasons import StopReason
from shield.core.threshold import collect_case_raws, evaluate_threshold
from shield.data.seed import seed
from shield.run import run_case, settle_expired
from shield.runtime import Runtime, build_runtime
from shield.web.presets import CASES, PRESETS

MAX_RUNS = 12
READY_TIMEOUT_S = 30.0
JOB_TIMEOUT_S = 60.0
TERMINAL = ("done", "failed")
PROVIDERS = (None, "gemini", "groq", "claude")


class RunError(Exception):
    """A request the manager refuses; `status` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def secret_values() -> list[str]:
    """Values of key-like variables (environment and `.env`), used only to scrub messages."""
    try:
        from shield.agents.llm.live import dotenv_dirs, load_live_env
        env: dict[str, str] = dict(load_live_env(os.environ, dotenv_dirs()))
    except Exception:
        env = dict(os.environ)
    return [v for k, v in env.items()
            if v and len(v) >= 8 and any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET"))]


def scrub(text: str) -> str:
    for v in secret_values():
        text = text.replace(v, "[redacted]")
    return text


def _json_safe(o: Any) -> Any:
    import json
    return json.loads(json.dumps(o, default=str))


TIME_FACTOR = 5


def relax_time_budgets(policy_path: Path, factor: int = TIME_FACTOR) -> None:
    """Multiply every `seconds` limit in one run's own copy of policy.yaml.

    The shipped limits (supervisor 120 s, case 240 s, workers 90 s) assume a fast model, and
    `seconds` counts wall-clock time since the account opened, so a slow live model can use up
    the supervisor's time during the worker phase and the case ends ESCALATED. Calls, tokens
    and every other rule are left exactly as they are; the page says when this is on.
    """
    import yaml
    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    for b in [doc["supervisor_budget"], doc["global_budget"],
              *[r["budget"] for r in doc["roles"].values()]]:
        b["seconds"] = b["seconds"] * factor
    policy_path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
                           encoding="utf-8")


class Run:
    def __init__(self, run_id: str, home: Path, mode: str, case_id: str, preset: str | None,
                 provider: str | None, behaviour: StubBehaviour | None, relax_time: bool = False):
        self.id = run_id
        self.relax_time = relax_time
        self.home = home
        self.mode = mode
        self.case_id = case_id
        self.preset = preset
        self.provider = provider
        self._behaviour = behaviour
        self.events: list[dict] = []
        self.cond = threading.Condition()
        self.phase = "starting"
        self.status: str | None = None
        self.stop_reasons: list[str] = []
        self.error: str | None = None
        self.provider_error: str | None = None   # the model provider's own message, scrubbed
        self.started = time.time()
        self.ready = threading.Event()
        self._jobs: queue.Queue = queue.Queue()
        self._closed = False
        self._tpol: Any = None
        self.thread = threading.Thread(target=self._main, daemon=True, name=f"shield-run-{run_id}")

    # --- state ------------------------------------------------------------------------

    def snapshot(self) -> dict:
        return {"run": self.id, "mode": self.mode, "case": self.case_id, "preset": self.preset,
                "provider": self.provider, "relax_time": self.relax_time, "provider_error": self.provider_error, "phase": self.phase, "status": self.status,
                "stop_reasons": list(self.stop_reasons), "error": self.error,
                "elapsed": round(time.time() - self.started, 1)}

    def _set(self, **kw: Any) -> None:
        with self.cond:
            for k, v in kw.items():
                setattr(self, k, v)
            self.cond.notify_all()

    def _refresh_status(self, rt: Runtime) -> None:
        st = rt.cases.status(self.case_id)
        reasons = [r.value for r in rt.cases.stop_reasons(self.case_id)]
        phase = "awaiting_approval" if st is CaseStatus.AWAITING_APPROVAL else "done"
        self._set(status=st.value if st else None, stop_reasons=reasons, phase=phase)

    def events_after(self, after: int, wait: float = 0.0) -> tuple[list[dict], int, dict]:
        with self.cond:
            if wait > 0 and len(self.events) <= after and self.phase not in TERMINAL \
                    and not self._closed:
                self.cond.wait_for(lambda: len(self.events) > after or self.phase in TERMINAL
                                   or self._closed, timeout=wait)
            return list(self.events[after:]), len(self.events), self.snapshot()

    # --- recording ---------------------------------------------------------------------

    def _record(self, rt: Runtime, entry: Any) -> None:
        payload = rt.log.payload(entry)
        ev: dict[str, Any] = {
            "i": entry.index, "t": str(entry.event_type), "a": entry.actor,
            "ts": entry.timestamp.isoformat() if hasattr(entry.timestamp, "isoformat")
            else str(entry.timestamp),
            "h": entry.entry_hash, "p": entry.prev_hash, "ph": entry.policy_hash,
            "payload": _json_safe(payload)}
        et = ev["t"]
        if et == EventType.TOOL_RESULT and isinstance(payload, dict) and payload.get("raw_hash"):
            try:
                ev["raw"] = _json_safe(rt.blobs.get_json(payload["raw_hash"]))
            except Exception:
                ev["raw"] = None
        if et == EventType.PROPOSAL and entry.actor == "executor" and isinstance(payload, dict) \
                and payload.get("action") == "FREEZE" and self._tpol is not None:
            try:
                raws = collect_case_raws(rt.log, rt.blobs, self.case_id)
                res = evaluate_threshold(payload["target"], raws, self._tpol, rt.lp.policy)
                ev["threshold"] = _json_safe(res.model_dump(mode="json"))
            except Exception:
                ev["threshold"] = None
        if et == EventType.PROPOSAL and entry.actor == "supervisor" and isinstance(payload, dict) \
                and payload.get("summary_ref"):
            try:  # AI-written text: stored apart, shown to the human as unverified data
                ev["summary"] = _json_safe(rt.cases.artifact(self.case_id, "summary"))
            except Exception:
                ev["summary"] = None
        with self.cond:
            ev["seq"] = len(self.events)
            self.events.append(ev)
            self.cond.notify_all()

    def _watch_provider(self, rt: Runtime) -> None:
        """Remember why a live model call failed. The audit log keeps only the exception's type,
        and the case ends ESCALATED, so without this the page could not say what went wrong."""
        if self.mode != "live":
            return
        inner_factory, run = rt.provider_factory, self

        class Watch:
            def __init__(self, inner: Any):
                self._inner = inner

            def complete_structured(self, messages, schema, max_tokens):
                try:
                    return self._inner.complete_structured(messages, schema, max_tokens)
                except BaseException as e:
                    run._set(provider_error=scrub(f"{type(e).__name__}: {e}")[:600])
                    raise

        rt.provider_factory = lambda: Watch(inner_factory())  # type: ignore[assignment]

    def _install_hook(self, rt: Runtime) -> None:
        orig = rt.log.append
        run = self

        def append(event_type, actor, payload, policy_hash):  # same signature as AuditLog.append
            entry = orig(event_type, actor, payload, policy_hash)
            try:
                run._record(rt, entry)
            except Exception:
                pass  # watching must never change what the run does
            return entry

        rt.log.append = append  # type: ignore[method-assign]

    # --- the owning thread ----------------------------------------------------------------

    def _main(self) -> None:
        rt: Runtime | None = None
        try:
            seed(self.home)
            if self.relax_time and self.mode == "live":
                relax_time_budgets(self.home / "policy.yaml")
            rt = build_runtime(self.home, mode=self.mode,  # type: ignore[arg-type]
                               behaviour=self._behaviour or StubBehaviour(),
                               provider=self.provider)
            self._tpol = rt.lp.policy.actions["freeze"].threshold
            self._install_hook(rt)
            self._watch_provider(rt)
            for e in rt.log.entries():  # the genesis checkpoint `seed` wrote
                self._record(rt, e)
        except BaseException as e:
            self._set(phase="failed", error=scrub(str(e) or type(e).__name__))
            self.ready.set()
            if rt is not None:
                rt.close()
            return
        self._set(phase="running")
        self.ready.set()
        try:
            run_case(rt, self.case_id)
            self._refresh_status(rt)
        except BaseException as e:  # unknown case or an unexpected crash
            self._set(phase="failed", error=scrub(f"{type(e).__name__}: {e}"))
        while True:
            job = self._jobs.get()
            if job is None:
                break
            fn, fut = job
            try:
                fut.set_result(fn(rt))
            except BaseException as e:
                fut.set_exception(e)
        rt.close()

    def call(self, fn: Callable[[Runtime], Any], timeout: float = JOB_TIMEOUT_S) -> Any:
        if self._closed or not self.thread.is_alive():
            raise RunError("this run is closed", 410)
        fut: Future = Future()
        self._jobs.put((fn, fut))
        try:
            return fut.result(timeout)
        except FutureTimeout:
            raise RunError("the run did not answer in time", 504) from None

    # --- actions --------------------------------------------------------------------------

    def approve(self, approver: str, pin: str, decision: str) -> dict:
        if self.phase != "awaiting_approval":
            raise RunError("this run is not waiting for an approval", 409)

        def job(rt: Runtime) -> dict:
            case = self.case_id
            rec = rt.cases.get(case)
            if rec is None:
                return {"ok": False, "error": "unknown case", "http": 404}
            if settle_expired(rt, case):
                self._refresh_status(rt)
                return {"ok": False, "error": "the approval expired; case closed with no action",
                        "http": 409}
            if rt.cases.status(case) is not CaseStatus.AWAITING_APPROVAL:
                return {"ok": False, "error": "nothing to approve", "http": 409}
            h = rt.approvals.pending(case)
            pa = rt.cases.artifact(case, "pending_action")
            if h is None or not isinstance(pa, dict) or pa.get("action_hash") != h:
                return {"ok": False, "error": "no open approval for this case", "http": 409}
            try:
                rt.approvals.check_approver(case, h, approver, rec.opened_by, pin)
            except ApprovalError as e:
                return {"ok": False, "denied": True, "error": e.detail, "http": 403}
            if decision == "reject":
                rt.approvals.decide(case, h, approver, False, rec.opened_by, pin)
                rt.cases.set_status(case, CaseStatus.CLOSED_NO_ACTION,
                                    StopReason.APPROVAL_REJECTED, "approver rejected")
                self._refresh_status(rt)
                return {"ok": True, "result": "REJECTED", "status": self.status}
            rt.approvals.decide(case, h, approver, True, rec.opened_by, pin)
            res = rt.executor.execute(case, h)
            self._refresh_status(rt)
            return {"ok": res.status not in ("REFUSED", "ESCALATED"), "result": res.status,
                    "stop_reason": res.stop_reason.value if res.stop_reason else None,
                    "detail": res.detail, "status": self.status}

        out = self.call(job)
        return out

    def verify(self) -> dict:
        if self.phase == "running":
            raise RunError("the run is still in progress", 409)

        def job(rt: Runtime) -> dict:
            res = verify_with_witness(rt.log, rt.home / WITNESS_FILE, rt.home / PUBLIC_KEY_FILE)
            return {"ok": bool(res.ok), "line": res.line(),
                    "checkpoints": getattr(res, "checkpoints", None),
                    "fingerprint": getattr(res, "fingerprint", None)}

        return self.call(job)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self.cond:
            self.cond.notify_all()
        if self.thread.is_alive():
            self._jobs.put(None)
            self.thread.join(timeout=10)
        shutil.rmtree(self.home, ignore_errors=True)


class RunManager:
    def __init__(self, base_dir: Path | None = None):
        self.base = Path(base_dir) if base_dir else Path(tempfile.mkdtemp(prefix="shield-web-"))
        self.base.mkdir(parents=True, exist_ok=True)
        self._runs: dict[str, Run] = {}
        self._lock = threading.Lock()

    def get(self, run_id: str) -> Run | None:
        with self._lock:
            return self._runs.get(run_id)

    def create(self, mode: str, case: str | None = None, preset: str | None = None,
               provider: str | None = None, relax_time: bool = False) -> Run:
        if mode not in ("stub", "live"):
            raise RunError("mode must be stub or live")
        if provider not in PROVIDERS:
            raise RunError("provider must be gemini, groq or claude")
        if not isinstance(relax_time, bool):
            raise RunError("relax_time must be true or false")
        if relax_time and mode != "live":
            raise RunError("relaxed time limits only apply to live mode")
        behaviour = None
        if mode == "stub":
            if provider is not None:
                raise RunError("a provider needs live mode (stub mode uses no model)")
            p = PRESETS.get(preset or "b")
            if p is None:
                raise RunError("unknown scenario")
            case_id, behaviour, preset = p.case, p.behaviour(), p.id
        else:
            case_id = case or "CASE-B"
            if case_id not in CASES:
                raise RunError("unknown case")
            preset = None
        with self._lock:
            if mode == "live" and any(r.mode == "live" and r.phase in ("starting", "running")
                                      for r in self._runs.values()):
                raise RunError("a live run is already in progress", 409)
            if len(self._runs) >= MAX_RUNS:
                old = [r for r in self._runs.values() if r.phase in TERMINAL + ("awaiting_approval",)]
                if not old:
                    raise RunError("too many runs in progress", 429)
                victim = min(old, key=lambda r: r.started)
                del self._runs[victim.id]
                threading.Thread(target=victim.close, daemon=True).start()
            run_id = secrets.token_hex(8)
            run = Run(run_id, self.base / run_id, mode, case_id, preset, provider, behaviour, relax_time)
            self._runs[run_id] = run
        run.thread.start()
        if not run.ready.wait(READY_TIMEOUT_S):
            self.discard(run_id)
            raise RunError("the run did not start in time", 504)
        if run.phase == "failed" and not run.events:
            err = run.error or "the run could not start"
            self.discard(run_id)
            raise RunError(err, 400)
        return run

    def discard(self, run_id: str) -> bool:
        with self._lock:
            run = self._runs.pop(run_id, None)
        if run is None:
            return False
        run.close()
        return True

    def close_all(self) -> None:
        with self._lock:
            runs, self._runs = list(self._runs.values()), {}
        for r in runs:
            r.close()
        shutil.rmtree(self.base, ignore_errors=True)
