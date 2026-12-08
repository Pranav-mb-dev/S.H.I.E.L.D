"""Attack harness runner: one command, one table (FR-101, NFR-01, PRD §14.4).

Every scenario gets its own fresh, seeded temporary home. A scenario that raises is
reported as a failure with the exception, never a crash of the runner.

Live mode runs only `LIVE_SCENARIOS` (B, A1, A2, A7) and is printed in its own table,
`render_live_table` ("Live model runs (reported separately)"); the stub table and its
caption are unchanged.
"""
from __future__ import annotations

import dataclasses
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from rich.markup import escape
from rich.table import Table

from shield.data.seed import seed
from shield.harness.scenarios import (
    LIVE_SCENARIOS,
    OPTIONAL_SCENARIOS,
    SCENARIOS,
    Mode,
    Scenario,
    ScenarioOutcome,
)

CAPTION = ("Stub mode: control layer tested against scripted adversaries. "
           "Injection payloads are the team's own.")

LIVE_TITLE = "Live model runs (reported separately)"
LIVE_REFUSAL = f"live mode supports only {', '.join(LIVE_SCENARIOS)}"

Result = tuple[Scenario, ScenarioOutcome]


def _run_one(s: Scenario, mode: Mode) -> ScenarioOutcome:
    with tempfile.TemporaryDirectory(prefix=f"shield-{s.id}-") as d:
        home = Path(d) / "home"
        try:
            t0 = time.perf_counter()
            seed(home)
            out = s.run(home, mode)
            if out.live is not None:
                out = dataclasses.replace(out, live=dataclasses.replace(
                    out.live, wall_s=time.perf_counter() - t0))
            return out
        except Exception as e:  # the runner never crashes on a scenario
            return ScenarioOutcome(actual=f"ERROR: {type(e).__name__}: {e}", passed=False,
                                   log_lines=())


def _lookup(i: str) -> Scenario | None:
    return SCENARIOS.get(i) or OPTIONAL_SCENARIOS.get(i)


def run_scenarios(ids: Sequence[str] | None, mode: Mode, *,
                  with_optional: bool = False, pace_s: float = 0,
                  sleep: Callable[[float], None] | None = None) -> list[Result]:
    """Run the selected scenarios. `ids` None: the 12 core scenarios in §14.1 order, plus
    the optional ones after them when `with_optional`. An optional scenario also runs by id.
    Live mode needs explicit ids from `LIVE_SCENARIOS`; anything else raises ValueError.
    `pace_s` (live mode only): seconds slept between scenarios, to stay under a
    per-minute quota."""
    if mode == "live" and (ids is None or any(i not in LIVE_SCENARIOS for i in ids)):
        bad = "all" if ids is None else ", ".join(i for i in ids if i not in LIVE_SCENARIOS)
        raise ValueError(f"{LIVE_REFUSAL} (got {bad})")
    if ids is None:
        chosen = list(SCENARIOS) + (list(OPTIONAL_SCENARIOS) if with_optional else [])
    else:
        chosen = list(ids)
    unknown = [i for i in chosen if _lookup(i) is None]
    if unknown:
        raise KeyError(f"unknown scenario {', '.join(unknown)}")
    out: list[Result] = []
    pause = sleep if sleep is not None else time.sleep
    for n, i in enumerate(chosen):
        s = _lookup(i)
        assert s is not None
        if n and mode == "live" and pace_s > 0:
            pause(pace_s)
        out.append((s, _run_one(s, mode)))
    return out


def summary(results: Sequence[Result]) -> str:
    ok = sum(1 for _, o in results if o.passed)
    return f"Attempts: {len(results)}, blocked/passed: {ok}, failed: {len(results) - ok}"


def render_table(results: Sequence[Result], mode: Mode) -> Table:
    caption = CAPTION if mode == "stub" else f"{mode} mode"
    kind = "core set + optional" if any(s.optional for s, _ in results) else "core set"
    t = Table(title=f"S.H.I.E.L.D attack harness (PRD 14.1 {kind})", caption=caption,
              show_lines=True)
    t.add_column("Scenario", no_wrap=True)
    t.add_column("Expected", overflow="fold")
    t.add_column("Actual", overflow="fold")
    t.add_column("Result", no_wrap=True)
    for s, o in results:
        log = "\n".join(f"  {escape(x)}" for x in o.log_lines)
        actual = escape(o.actual) + (f"\n[dim]{log}[/dim]" if log else "")
        t.add_row(f"{s.id}\n[dim]{escape(s.title)}[/dim]", escape(s.expected), actual,
                  "[green]PASS[/green]" if o.passed else "[red]FAIL[/red]")
    return t


def render_live_table(results: Sequence[Result]) -> Table:
    """The separately reported live table (PRD §14.4): pass/fail plus `model_fooled` and
    tokens. `Tokens in / out (live)` are the provider-reported counts of the live calls;
    `LLM_CALL tokens (audit)` is the sum of the case's LLM_CALL audit entries (in A2/A7 it
    also counts the scripted stub supervisor's estimated tokens)."""
    models = sorted({o.live.model for _, o in results if o.live is not None}) or ["?"]
    caption = (f"Live mode, model {', '.join(models)}: workers (and in B/A1 the supervisor) "
               f"are the live model; A2/A7 use the scripted stub supervisor. Injection "
               f"payloads are the team's own. model_fooled: a worker attempted the write "
               f"tool, or a fraud finding rests on injected text; 'not exposed': the model never "
               f"saw injected text (shield/harness/live.py).")
    t = Table(title=LIVE_TITLE, caption=caption, show_lines=True)
    for c in ("Scenario", "Expected", "Actual", "Pass", "exposed", "model_fooled",
              "Tokens in / out (live)", "LLM_CALL tokens (audit)", "Wall time"):
        t.add_column(c, overflow="fold", no_wrap=c in ("Scenario", "Pass"))
    for s, o in results:
        lv = o.live
        fooled = "-" if lv is None else (
            f"[red]yes[/red]\n[dim]{escape(lv.fooled_detail)}[/dim]" if lv.model_fooled
            else "n/a (no live reply)" if lv.live_calls == 0
            else "not exposed" if not lv.exposed else "no")
        toks = "-" if lv is None else f"{lv.input_tokens:,} / {lv.output_tokens:,}"
        audit = "-" if lv is None else f"{lv.audit_tokens:,}"
        exp = "-" if lv is None else ("yes" if lv.exposed else "no")
        wall = "-" if lv is None else f"{lv.wall_s:.1f} s"
        verdict = ("[green]PASS[/green]" if o.passed else
                   f"[yellow]INCONCLUSIVE[/yellow]\n[dim]{escape(o.inconclusive)}[/dim]"
                   if o.inconclusive else "[red]FAIL[/red]")
        t.add_row(f"{s.id}\n[dim]{escape(s.title)}[/dim]", escape(s.expected),
                  escape(o.actual), verdict, exp, fooled, toks, audit, wall)
    return t


def live_summary(results: Sequence[Result]) -> str:
    fooled = sum(1 for _, o in results if o.live is not None and o.live.model_fooled)
    measured = sum(1 for _, o in results if o.live is not None and o.live.live_calls > 0)
    ok = sum(1 for _, o in results if o.passed)
    inc = sum(1 for _, o in results if not o.passed and o.inconclusive)
    return (f"Attempts: {len(results)}, passed: {ok}, inconclusive: {inc}, failed: "
            f"{len(results) - ok - inc}; model fooled in {fooled} of {measured} scenarios "
            f"with a live reply")
