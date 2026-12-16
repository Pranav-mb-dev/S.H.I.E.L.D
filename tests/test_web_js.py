"""Run the page's pure JavaScript (step building and views) against real run events.

The events come from real stub runs of every scenario the page offers, including an approval,
a rejection and wrong-PIN attempts. Skipped when Node.js is not installed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from shield.web.presets import PRESETS
from shield.web.runs import RunManager
from shield.web.server import policy_meta

NODE = shutil.which("node")
JS = Path(__file__).resolve().parent / "js" / "flow.test.cjs"
PIN = "246810"


def _settle(run):
    deadline = time.time() + 60
    while run.phase in ("starting", "running"):
        assert time.time() < deadline, "run did not settle"
        time.sleep(0.02)


def _grab(run):
    events, _, state = run.events_after(0)
    return {"events": events, "state": state}


@pytest.fixture(scope="module")
def fixture_file(tmp_path_factory):
    base = tmp_path_factory.mktemp("webjs")
    mgr = RunManager(base / "runs")
    scenarios = {}
    try:
        for pid in PRESETS:
            r = mgr.create("stub", preset=pid)
            _settle(r)
            scenarios[pid] = _grab(r)
        r = mgr.create("stub", preset="b")
        _settle(r)
        r.approve("APR-01", PIN, "approve")
        scenarios["b_approved"] = _grab(r)
        r = mgr.create("stub", preset="b")
        _settle(r)
        r.approve("APR-01", PIN, "reject")
        scenarios["b_rejected"] = _grab(r)
        r = mgr.create("stub", preset="b")
        _settle(r)
        r.approve("APR-01", "000000", "approve")
        r.approve("INV-01", "135791", "approve")
        scenarios["b_wrongpin"] = _grab(r)
        path = base / "fixture.json"
        path.write_text(json.dumps({"meta": policy_meta(), "scenarios": scenarios}), encoding="utf-8")
        yield path
    finally:
        mgr.close_all()


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_page_logic_passes_its_node_checks(fixture_file):
    res = subprocess.run([NODE, str(JS), str(fixture_file)], capture_output=True, text=True,
                         timeout=120, cwd=JS.parent.parent.parent)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "JS checks passed" in res.stdout
