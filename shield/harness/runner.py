"""Attack harness runner: one command, one table (FR-101, NFR-01, PRD §14.4).

Every scenario gets its own fresh, seeded temporary home. A scenario that raises is
reported as a failure with the exception, never a crash of the runner.
"""
from __future__ import annotations

import tempfile
from collections.abc import Sequence
from pathlib import Path

from rich.markup import escape
from rich.table import Table

from shield.data.seed import seed
from shield.harness.scenarios import (
    OPTIONAL_SCENARIOS,
    SCENARIOS,
    Mode,
    Scenario,
    ScenarioOutcome,
)

CAPTION = ("Stub mode: control layer tested against scripted adversaries. "
           "Injection payloads are the team's own.")

Result = tuple[Scenario, ScenarioOutcome]


def _run_one(s: Scenario, mode: Mode) -> ScenarioOutcome:
    with tempfile.TemporaryDirectory(prefix=f"shield-{s.id}-") as d:
        home = Path(d) / "home"
        try:
            seed(home)
            return s.run(home, mode)
        except Exception as e:  # the runner never crashes on a scenario
            return ScenarioOutcome(actual=f"ERROR: {type(e).__name__}: {e}", passed=False,
                                   log_lines=())


def _lookup(i: str) -> Scenario | None:
    return SCENARIOS.get(i) or OPTIONAL_SCENARIOS.get(i)


def run_scenarios(ids: Sequence[str] | None, mode: Mode, *,
                  with_optional: bool = False) -> list[Result]:
    """Run the selected scenarios. `ids` None: the 12 core scenarios in §14.1 order, plus
    the optional ones after them when `with_optional`. An optional scenario also runs by id."""
    if ids is None:
        chosen = list(SCENARIOS) + (list(OPTIONAL_SCENARIOS) if with_optional else [])
    else:
        chosen = list(ids)
    unknown = [i for i in chosen if _lookup(i) is None]
    if unknown:
        raise KeyError(f"unknown scenario {', '.join(unknown)}")
    out: list[Result] = []
    for i in chosen:
        s = _lookup(i)
        assert s is not None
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
