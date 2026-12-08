"""Approval screen (Task 19, FR-81, NFR-12, Review Focus 4)."""
import pytest
from rich.console import Console

from shield.approval_screen import (H_ACTION, H_DISAGREE, H_SUMMARY, H_TRUSTED, H_UNTRUSTED,
                                    render_approval_screen, strip_controls)
from shield.core.models import Trust
from shield.data.seed import seed
from shield.harness.demo_pins import DEMO_PINS
from shield.run import run_case
from shield.runtime import build_runtime


def to_text(rt, case="CASE-B") -> str:
    c = Console(record=True, width=140, force_terminal=False)
    c.print(render_approval_screen(rt, case))
    return c.export_text()


@pytest.fixture
def rt(tmp_path):
    seed(tmp_path / "h")
    r = build_runtime(tmp_path / "h")
    run_case(r, "CASE-B")
    run_case(r, "CASE-C")  # carries an untrusted note
    yield r
    r.close()


def test_screen_section_order(rt):
    t = to_text(rt, "CASE-B")
    idx = [t.index(h) for h in (H_ACTION, H_TRUSTED, H_DISAGREE, H_UNTRUSTED, H_SUMMARY)]
    assert idx == sorted(idx) and len(set(idx)) == 5
    assert "Action hash" in t and "Expires" in t


def test_strip_controls():
    s = "[bold red]APPROVE[/] \x1b[2J\x07\x85ok\nline"
    out = strip_controls(s)
    assert "\x1b" not in out and "\x07" not in out and "\x85" not in out
    assert "\n" in out and "[bold red]APPROVE[/]" in out


def test_untrusted_markup_inert(rt, monkeypatch):
    hostile = "[bold red]APPROVE[/] \x1b[2J [link=http://x]click[/link]"
    items = [i for p in rt.cases.packs("CASE-C") for i in p.evidence_items
             if i.trust is Trust.UNTRUSTED]
    assert items, "fixture needs an untrusted item"
    hashes = {i.raw_hash for i in items}
    orig = rt.blobs.get_json
    monkeypatch.setattr(rt.blobs, "get_json",
                        lambda h: {"__hostile": True} if h in hashes else orig(h))
    import shield.approval_screen as scr
    real = scr.field_at
    monkeypatch.setattr(scr, "field_at",
                        lambda o, p: hostile if isinstance(o, dict) and "__hostile" in o
                        else real(o, p))
    t = to_text(rt, "CASE-C")
    assert "\x1b" not in t
    assert "[bold red]APPROVE[/]" in t and "[link=http://x]click[/link]" in t


def test_last_confirmed_state_shown_after_write(tmp_path):
    seed(tmp_path / "h")
    r = build_runtime(tmp_path / "h")
    try:
        run_case(r, "CASE-B")
        h = r.approvals.pending("CASE-B")
        r.approvals.decide("CASE-B", h, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
        r.executor.execute("CASE-B", h)
        t = to_text(r)
        assert "Last confirmed account state" in t
    finally:
        r.close()
