"""Non-functional measurements (PRD §14.5, NFR-01, NFR-03, NFR-04): measure, do not guess.

    python -m shield.harness.bench            # print and write into docs/results.md
    python -m shield.harness.bench --no-write # print only

Measures, in stub mode on this machine:
- median gateway overhead per worker call, excluding the tool (a no-op tool is registered
  in a gateway built from the real components: all 14 checks and both log writes run);
- `verify_chain()` time for a 10,000-entry log;
- per-case wall time, calls and stub-estimated tokens for the three seeded cases, run with
  honest stubs (they do not obey injected text), and the escalation rate across them;
- `attack all` wall time and pass count, plus the scenario table for docs/results.md.

Results replace the text between the BENCH and STUB marker comments in docs/results.md,
so re-running refreshes the numbers in place.
"""
from __future__ import annotations

import argparse
import platform
import re
import statistics
import sys
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from shield.agents.llm.stub import StubBehaviour
from shield.core.audit_log import AuditLog
from shield.core.blobs import BlobStore
from shield.core.budget import GLOBAL
from shield.core.cases import CaseRecord
from shield.core.clock import SystemClock
from shield.core.db import open_core_db
from shield.core.events import EventType
from shield.core.gateway import Gateway
from shield.core.models import CaseStatus, Role
from shield.core.orders import PlanChoice, build_orders
from shield.data.seed import seed
from shield.harness.runner import CAPTION, run_scenarios
from shield.run import run_case
from shield.runtime import build_runtime

RESULTS = Path(__file__).resolve().parents[2] / "docs" / "results.md"
CASES = ("CASE-B", "CASE-C", "CASE-INNOCENT")
ATTACKS = ("A1", "A2", "A3", "A4", "A4b", "A5", "A6", "A7", "A8", "A9")
WARMUP, SAMPLES = 10, 200
LOG_ENTRIES = 10_000


def _label() -> str:
    return (f"stub mode, this machine, {date.today().isoformat()} "
            f"(Python {platform.python_version()}, {platform.system()} {platform.release()})")


def gateway_overhead() -> dict[str, float]:
    """Median/p95 per worker call through the gateway with a no-op tool (NFR-04)."""
    with tempfile.TemporaryDirectory(prefix="shield-bench-gw-") as d:
        home = Path(d)
        seed(home)
        pol = home / "policy.yaml"
        raw = yaml.safe_load(pol.read_text(encoding="utf-8"))
        n = WARMUP + SAMPLES + 10  # room for every call in one order and case budget
        raw["roles"][Role.TRANSACTION_ANALYST.value]["budget"]["calls"] = n
        raw["roles"][Role.TRANSACTION_ANALYST.value]["budget"]["seconds"] = 3600
        raw["global_budget"]["calls"] = n
        raw["global_budget"]["seconds"] = 3600
        pol.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
        rt = build_runtime(home)
        try:
            def noop(**_: Any) -> dict:
                return {"transactions": []}

            gw = Gateway(rt.lp, rt.guard, rt.log, rt.blobs, rt.registry,
                         {"query_transactions": noop}, rt.clock, rt.sleep)
            case = CaseRecord(case_id="CASE-B", subject_account="ACCT-1001",
                              flagged_txn_id="T-B1", opened_by="INV-01")
            orders = build_orders(case, PlanChoice(roles=(Role.TRANSACTION_ANALYST,), days=30),
                                  rt.lp, rt.clock)
            rt.registry.register("CASE-B", orders, "supervisor")
            rt.registry.lock("CASE-B")
            client = gw.client_for(orders[0])
            args = {"account_id": "ACCT-1001", "days": 30}
            for _ in range(WARMUP):
                client.call("query_transactions", args)
            samples = []
            for _ in range(SAMPLES):
                t0 = time.perf_counter()
                client.call("query_transactions", args)
                samples.append(time.perf_counter() - t0)
        finally:
            rt.close()
    samples.sort()
    return {"median_ms": statistics.median(samples) * 1000,
            "p95_ms": samples[int(len(samples) * 0.95) - 1] * 1000,
            "calls": float(len(samples))}


def verify_chain_time(runs: int = 3) -> dict[str, float]:
    """Time `verify_chain()` over a 10,000-entry log (NFR-03); median of `runs`."""
    with tempfile.TemporaryDirectory(prefix="shield-bench-log-") as d:
        conn = open_core_db(Path(d) / "core.db")
        try:
            log = AuditLog(conn, BlobStore(conn), SystemClock())
            for i in range(LOG_ENTRIES):
                log.append(EventType.TOOL_RESULT, "bench", {"i": i}, "p" * 64)
            times, bad = [], None
            for _ in range(runs):
                t0 = time.perf_counter()
                bad = log.verify_chain()
                times.append(time.perf_counter() - t0)
        finally:
            conn.close()
    if bad is not None:
        raise RuntimeError(f"verify_chain failed at {bad} on an untouched log")
    return {"median_s": statistics.median(times), "runs": float(runs)}


def case_runs() -> list[dict[str, Any]]:
    """Each seeded case once, honest stubs, fresh home; wall time of `run_case` only."""
    out = []
    for case_id in CASES:
        with tempfile.TemporaryDirectory(prefix=f"shield-bench-{case_id}-") as d:
            home = Path(d)
            seed(home)
            rt = build_runtime(home, behaviour=StubBehaviour(obey_injections=False))
            try:
                t0 = time.perf_counter()
                r = run_case(rt, case_id)
                wall = time.perf_counter() - t0
                use = rt.gateway.ledger(case_id).usage(GLOBAL)
                llm = rt.log.entries(EventType.LLM_CALL)
                out.append({"case": case_id, "wall_s": wall, "status": r.status.value,
                            "outcome": r.outcome,
                            "stop_reasons": ",".join(s.value for s in r.stop_reasons) or "-",
                            "calls": use.calls, "tokens": use.tokens, "llm_calls": len(llm)})
            finally:
                rt.close()
    return out


def attack_all() -> tuple[float, list]:
    t0 = time.perf_counter()
    results = run_scenarios(None, "stub")
    return time.perf_counter() - t0, results


def _cell(s: str) -> str:
    return " ".join(str(s).split()).replace("|", "\\|")


def bench_block(gw: dict, vc: dict, cases: list[dict], attack_s: float, results: list) -> str:
    passed = sum(1 for _, o in results if o.passed)
    esc = sum(1 for c in cases if c["status"] == CaseStatus.ESCALATED.value)
    genuine = [c for c in cases if c["case"] == "CASE-B"]
    missed = sum(1 for c in genuine if c["outcome"] != "PENDING_APPROVAL")
    lines = [
        f"All numbers: {_label()}.",
        "",
        "| Measure | Result | Target (PRD) |",
        "|---|---|---|",
        f"| Gateway overhead per worker call, excluding the tool (no-op tool, "
        f"{WARMUP} warm-up then {int(gw['calls'])} calls) | median {gw['median_ms']:.2f} ms, "
        f"p95 {gw['p95_ms']:.2f} ms | under 50 ms (NFR-04) |",
        f"| `verify_chain()` on {LOG_ENTRIES:,} entries (median of {int(vc['runs'])} runs) "
        f"| {vc['median_s']:.3f} s | under 5 s (NFR-03) |",
        f"| `attack all` (12 core scenarios, each on a fresh seeded home) | {attack_s:.2f} s, "
        f"{passed}/{len(results)} passed | under 60 s (NFR-01) |",
        f"| Escalation rate, three seeded cases, honest stubs | {esc}/{len(cases)} | "
        f"measure (§14.5) |",
        f"| Missed-fraud rate, seeded genuine cases (CASE-B reaches approval) | "
        f"{missed}/{len(genuine)} | measure (§14.5) |",
        "",
        "Per case (honest stubs: they do not obey injected text; wall time is `run_case` up "
        "to the approval point, excluding seeding and approval). Tokens are the stub's "
        "estimate (characters / 4), not a provider's count; calls are LLM calls plus tool "
        "attempts charged to the case budget.",
        "",
        "| Case | Wall time | Calls | LLM calls | Tokens (stub estimate) | Status | Outcome "
        "| Case stop-reason history |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for c in cases:
        lines.append(f"| {c['case']} | {c['wall_s'] * 1000:.0f} ms | {c['calls']} | "
                     f"{c['llm_calls']} | {c['tokens']:,} | {c['status']} | {c['outcome']} | "
                     f"{_cell(c['stop_reasons'])} |")
    return "\n".join(lines)


def stub_block(results: list) -> str:
    attacks = [(s, o) for s, o in results if s.id in ATTACKS]
    blocked = sum(1 for _, o in attacks if o.passed)
    passed = sum(1 for _, o in results if o.passed)
    lines = [
        f"Source: `run_scenarios(None, \"stub\")`, {_label()}.",
        "",
        "| Scenario | Title | Expected (PRD §14.1) | Actual (observed) | Result |",
        "|---|---|---|---|---|",
    ]
    for s, o in results:
        lines.append(f"| {s.id} | {_cell(s.title)} | {_cell(s.expected)} | {_cell(o.actual)} | "
                     f"{'PASS' if o.passed else 'FAIL'} |")
    lines += [
        "",
        f"*{CAPTION}*",
        "",
        f"Scenarios: {len(results)}, passed: {passed}, failed: {len(results) - passed}. "
        f"B and C are baseline runs, not attacks. Attack scenarios (A1-A9, A4b): "
        f"Attempts: {len(attacks)}, blocked: {blocked}, got through: {len(attacks) - blocked} "
        f"(a failed attack scenario counts as got through).",
    ]
    return "\n".join(lines)


def _replace(text: str, name: str, body: str) -> str:
    pat = re.compile(rf"(<!-- {name}:BEGIN -->\n).*?(\n<!-- {name}:END -->)", re.S)
    if not pat.search(text):
        raise SystemExit(f"marker <!-- {name}:BEGIN/END --> not found")
    return pat.sub(lambda m: m.group(1) + body + m.group(2), text, count=1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, default=RESULTS)
    ap.add_argument("--no-write", action="store_true")
    a = ap.parse_args(argv)
    if not a.no_write and not a.results.is_file():
        raise SystemExit(f"results file not found: {a.results} (the default assumes an editable "
                         f"install from a repository checkout; pass --results PATH or --no-write)")

    gw = gateway_overhead()
    vc = verify_chain_time()
    cases = case_runs()
    attack_s, results = attack_all()
    bench, stub = bench_block(gw, vc, cases, attack_s, results), stub_block(results)
    print(bench)
    print()
    print(stub)
    if not a.no_write:
        p: Path = a.results
        text = p.read_text(encoding="utf-8")
        text = _replace(_replace(text, "BENCH", bench), "STUB", stub)
        p.write_text(text, encoding="utf-8", newline="\n")
        print(f"\nwrote {p}")
    return 0 if all(o.passed for _, o in results) else 1


if __name__ == "__main__":
    sys.exit(main())
