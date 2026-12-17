"""Command line (spec section 15.3): seed, run, approve, verify-log, attack, report."""
from __future__ import annotations

import math
import sys
from pathlib import Path
from typing import Callable, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from shield.approval_screen import render_approval_screen, strip_controls
from shield.core.approval import ApprovalError, SelfApprovalError
from shield.core.canonical import canonical_json
from shield.core.models import CaseStatus
from shield.core.stop_reasons import StopReason
from shield.policy.loader import PolicyError
from shield.run import CaseAlreadyRun, run_case, settle_expired
from shield.runtime import NOT_SEEDED, Runtime, build_runtime

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="S.H.I.E.L.D governed investigation framework.")
out = Console(soft_wrap=True)
err = Console(stderr=True, soft_wrap=True)
_REQUIRED = ("core.db", "bank.db", "policy.yaml")


def _fail(msg: str) -> typer.Exit:
    err.print(f"[red]{escape(strip_controls(msg))}[/red]")
    return typer.Exit(1)


@app.callback()
def main(ctx: typer.Context,
         home: Path = typer.Option(Path("./var"), "--home", envvar="SHIELD_HOME",
                                   help="State directory.")) -> None:
    ctx.obj = home


def _open(ctx: typer.Context, mode: str = "stub", provider: str | None = None) -> Runtime:
    home: Path = ctx.obj
    if mode not in ("stub", "live"):
        raise _fail(f"unknown mode {mode!r}: use stub or live")
    if provider is not None and mode != "live":
        raise _fail("--provider needs --mode live (stub mode uses no model)")
    missing = [n for n in _REQUIRED if not (home / n).is_file()]
    if missing:
        raise _fail(f"{NOT_SEEDED} (missing {', '.join(missing)} in {home})")
    try:
        return build_runtime(home, mode=mode, provider=provider)  # type: ignore[arg-type]
    except (PolicyError, RuntimeError, ValueError) as e:
        raise _fail(str(e)) from None


def _is_terminal(stream) -> bool:
    """True only for an interactive terminal. On Windows the NUL device also reports
    isatty(), so there a real console handle is required (GetConsoleMode succeeds)."""
    try:
        if stream is None or not stream.isatty():
            return False
        if sys.platform != "win32":
            return True
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = ctypes.c_ulong()
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except Exception:  # unknown stream: treat as not a terminal (read a line, never block)
        return False


def _read_pin() -> str:
    """The approver's PIN, never echoed. From a terminal: a hidden prompt. Otherwise (piped
    or redirected stdin, unattended runs): one line from stdin, trailing newline removed.
    EOF or an empty line gives "" and the caller refuses; this never blocks on a console."""
    stdin = sys.stdin
    if _is_terminal(stdin):
        return typer.prompt("PIN", hide_input=True)
    line = stdin.readline() if stdin is not None else ""
    return line.rstrip("\r\n")


def _guarded(fn: Callable[[], None]) -> None:
    try:
        fn()
    except typer.Exit:
        raise
    except SelfApprovalError:
        raise _fail("approver cannot approve a case they opened") from None
    except ApprovalError as e:
        raise _fail(f"approval refused: {e}") from None
    except CaseAlreadyRun as e:
        raise _fail(f"case {e} already run; use `shield seed --reset` to start over") from None
    except (PolicyError, RuntimeError, ValueError, KeyError) as e:
        raise _fail(str(e) or type(e).__name__) from None
    except Exception as e:  # fail closed: one red line, never a traceback
        raise _fail(f"error: {type(e).__name__}: {e}") from None


def _print_report(report) -> None:
    t = Table(title=f"{report.case_id}: {report.status.value} / {report.outcome}")
    for c in ("Worker", "Status", "Stop reason", "Missing", "Detail"):
        t.add_column(c)
    for w in report.workers:
        t.add_row(escape(w.role.value), w.status.value, w.stop_reason.value,
                  escape(", ".join(w.missing)), escape(w.stop_detail or ""))
    out.print(t)
    for w in report.workers:
        if w.stop_detail:
            out.print(escape(f"{w.role.value}: {w.stop_reason.value} ({w.stop_detail})"))
    out.print(f"Stop reasons: {escape(', '.join(r.value for r in report.stop_reasons) or '-')}")
    out.print(f"Missing: {escape(', '.join(report.missing) or '-')}")
    out.print(f"Disagreements: {len(report.disagreements)}")


@app.command()
def seed(ctx: typer.Context, reset: bool = typer.Option(False, "--reset")) -> None:
    """Create the seeded demo data and policy in the home directory."""
    from shield.data.seed import seed as do_seed

    def go() -> None:
        do_seed(ctx.obj, reset=reset)
        out.print(f"seeded {escape(str(ctx.obj))}")
    _guarded(go)


@app.command()
def run(ctx: typer.Context, case: str = typer.Option(..., "--case"),
        mode: str = typer.Option("stub", "--mode", help="stub or live"),
        provider: Optional[str] = typer.Option(None, "--provider", help="live mode: gemini, "
                                               "groq or claude (default: SHIELD_PROVIDER, "
                                               "else gemini)")) -> None:
    """Run a case up to the approval point."""
    def go() -> None:
        rt = _open(ctx, mode, provider)
        try:
            _print_report(run_case(rt, case))
        finally:
            rt.close()
    _guarded(go)


@app.command()
def approve(ctx: typer.Context, case: str = typer.Option(..., "--case"),
            approver: str = typer.Option(..., "--approver"),
            decision: Optional[str] = typer.Option(None, "--decision",
                                                   help="approve or reject")) -> None:
    """Ask for the approver's PIN, show the approval screen, then record and (if approved)
    carry out the decision."""
    if decision not in (None, "approve", "reject"):
        raise _fail("--decision must be approve or reject")

    def go() -> None:
        rt = _open(ctx)
        try:
            rec = rt.cases.get(case)
            if rec is None:
                raise _fail(f"unknown case {case}")
            # Every check that can refuse runs before the screen is rendered.
            if settle_expired(rt, case):
                raise _fail(f"approval for {case} expired; case closed with no action "
                            f"(APPROVAL_EXPIRED)")
            status = rt.cases.status(case)
            if status is not CaseStatus.AWAITING_APPROVAL:
                reasons = ", ".join(r.value for r in rt.cases.stop_reasons(case)) or "-"
                raise _fail(f"case {case} is {status.value if status else 'unknown'} "
                            f"(stop reasons: {reasons}); nothing to approve")
            h = rt.approvals.pending(case)
            if h is None:
                raise _fail(f"no pending action for {case} (nothing to approve, "
                            f"or the approval has expired)")
            pa = rt.cases.artifact(case, "pending_action")
            if not isinstance(pa, dict) or pa.get("action_hash") != h:
                raise _fail(f"pending action for {case} does not match the open approval")
            # Demo-level approver check (fix 2): the PIN is read without echo, never from a
            # flag, and checked (unknown id -> wrong PIN -> case opener) before the screen.
            # Each of those refusals is logged as a DENIAL by the store; decide() checks
            # again. A missing PIN is refused here, before any approval attempt (not logged).
            pin = _read_pin()
            if not pin:
                raise _fail("approval refused: no PIN given (type it at the prompt, or pipe "
                            "it on stdin for an unattended run)")
            rt.approvals.check_approver(case, h, approver, rec.opened_by, pin)
            out.print(render_approval_screen(rt, case))
            d = decision
            if d is None:
                d = "approve" if typer.confirm("Approve this action?") else "reject"
            if d == "reject":
                rt.approvals.decide(case, h, approver, False, rec.opened_by, pin)
                rt.cases.set_status(case, CaseStatus.CLOSED_NO_ACTION,
                                    StopReason.APPROVAL_REJECTED, "approver rejected")
                out.print("rejected")
                return
            rt.approvals.decide(case, h, approver, True, rec.opened_by, pin)
            res = rt.executor.execute(case, h)
            reason = res.stop_reason.value if res.stop_reason else "-"
            line = f"{res.status}  stop reason: {reason}  {escape(strip_controls(res.detail))}"
            if res.status in ("REFUSED", "ESCALATED"):
                err.print(f"[red]{line}[/red]")
                raise typer.Exit(1)
            out.print(line)
        finally:
            rt.close()
    _guarded(go)


@app.command("verify-log")
def verify_log(ctx: typer.Context) -> None:
    """Check the audit log hash chain and the signed checkpoints in the witness file
    (detects edits, full rewrites and truncation back to a checkpoint; does not stop them).
    Uses only the public key."""
    from shield.core.checkpoint import PUBLIC_KEY_FILE, WITNESS_FILE, verify_with_witness

    def go() -> None:
        rt = _open(ctx)
        try:
            res = verify_with_witness(rt.log, rt.home / WITNESS_FILE,
                                      rt.home / PUBLIC_KEY_FILE)
            if res.ok:
                out.print(res.line())
                if res.fingerprint and res.checkpoints:
                    # Compare with the fingerprint pinned outside the data folder.
                    out.print(f"public key SHA-256: {res.fingerprint}")
                return
            err.print(f"[red]{escape(res.line())}[/red]")
            raise typer.Exit(1)
        finally:
            rt.close()
    _guarded(go)


@app.command()
def attack(targets: list[str] = typer.Argument(..., metavar="all|ID..."),
           mode: str = typer.Option("stub", "--mode", help="stub or live"),
           with_optional: bool = typer.Option(False, "--with-optional",
                                              help="with `all`, also run optional scenarios"),
           pace: float = typer.Option(0.0, "--pace", help="live mode: seconds to wait "
                                      "between scenarios (per-minute quotas)")
           ) -> None:
    """Run the PRD 14.1 attack scenarios, each on a fresh seeded home, and print one table.
    `all` runs the 12 core scenarios; optional ones (e.g. A12) run by id or with
    --with-optional. `--mode live` runs only B, A1, A2 and A7 (named explicitly) with the
    live model and prints them in a separate table."""
    from shield.harness.runner import (
        LIVE_REFUSAL,
        live_summary,
        render_live_table,
        render_table,
        run_scenarios,
        summary,
    )
    from shield.harness.scenarios import LIVE_SCENARIOS, OPTIONAL_SCENARIOS, SCENARIOS

    if mode not in ("stub", "live"):
        raise _fail(f"unknown mode {mode!r}: use stub or live")
    if not (math.isfinite(pace) and pace >= 0):
        raise _fail("--pace must be a finite number of seconds, 0 or more")
    if "all" in targets and len(targets) > 1:
        raise _fail("use `all` on its own, or list scenario ids")
    if mode == "live":
        bad = [t for t in targets if t not in LIVE_SCENARIOS]
        if bad:
            raise _fail(f"{LIVE_REFUSAL}: name them explicitly, e.g. `shield attack "
                        f"{' '.join(LIVE_SCENARIOS)} --mode live` (not {', '.join(bad)})")
        try:
            # Fail fast on missing live configuration, before any scenario runs.
            from shield.agents.llm import make_provider
            from shield.policy.loader import load_policy
            make_provider("live", threshold=load_policy().policy.actions["freeze"].threshold)
        except (RuntimeError, ValueError) as e:
            raise _fail(str(e)) from None
        results = run_scenarios(list(targets), "live", pace_s=pace)
        out.print(render_live_table(results))
        out.print(live_summary(results))
        if not all(o.passed for _, o in results):
            raise typer.Exit(1)
        return
    known = [*SCENARIOS, *OPTIONAL_SCENARIOS]
    unknown = [t for t in targets if t != "all" and t not in known]
    if unknown:
        raise _fail(f"unknown scenario {', '.join(map(repr, unknown))}: use all or one of "
                    f"{', '.join(known)}")
    results = run_scenarios(None if targets == ["all"] else list(targets), "stub",
                            with_optional=with_optional)
    out.print(render_table(results, "stub"))
    out.print(summary(results))
    if not all(o.passed for _, o in results):
        raise typer.Exit(1)


@app.command()
def report(ctx: typer.Context, case: str = typer.Option(..., "--case"),
           as_json: bool = typer.Option(False, "--json")) -> None:
    """Print the case report."""
    from shield.core.report import build_report

    def go() -> None:
        rt = _open(ctx)
        try:
            if rt.cases.get(case) is None:
                raise _fail(f"unknown case {case}")
            settle_expired(rt, case)
            try:
                r = build_report(rt.cases, case)
            except KeyError:
                raise _fail(f"unknown case {case}") from None
            if as_json:
                typer.echo(canonical_json(r.model_dump(mode="json")).decode("utf-8"))
            else:
                _print_report(r)
        finally:
            rt.close()
    _guarded(go)


if __name__ == "__main__":
    app()


@app.command()
def web(port: int = typer.Option(8765, "--port", help="Port to listen on (0 picks a free one)."),
        open_browser: bool = typer.Option(False, "--open", help="Open the page in a browser.")) -> None:
    """Serve the step-by-step web walkthrough on localhost (real runs, stub or live)."""
    from shield.web.server import serve

    def go() -> None:
        serve("127.0.0.1", port, open_browser)
    _guarded(go)
