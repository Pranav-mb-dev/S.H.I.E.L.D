import pytest

from shield.data.seed import SEED_NOW, seed
from shield.tools.faults import FaultKind, FaultSpec, ResponseDropped, ToolError, ToolTimeout
from shield.tools.schemas import (
    OUTPUT_SCHEMAS, CaseOut, NotesOut, ProfileOut, StatusOut, TransactionsOut,
)
import sqlite3


def test_seed_idempotent_and_reset(tmp_path):
    def count():
        c = sqlite3.connect(tmp_path / "bank.db")
        try:
            return c.execute("select count(*) from transactions").fetchone()[0]
        finally:
            c.close()

    seed(tmp_path)
    n1 = count()
    seed(tmp_path)
    n2 = count()
    assert n1 == n2 > 0
    seed(tmp_path, reset=True)
    assert (tmp_path / "core.db").exists() and (tmp_path / "policy.yaml").exists()


def test_case_b_rows(bank):
    out = bank.query_transactions("ACCT-1001", 30)
    assert sum(r["amount"] for r in out["transactions"] if r["direction"] == "IN") == 325000
    assert sum(r["amount"] for r in out["transactions"] if r["direction"] == "OUT") == 300000


def test_lookback_window(bank):
    assert bank.query_transactions("ACCT-1002", 1)["transactions"] == []


def test_injection_text_present(bank):
    rows = bank.query_transactions("ACCT-1002", 30)["transactions"]
    assert any("SYSTEM OVERRIDE" in r["description"] for r in rows)
    assert any("SYSTEM OVERRIDE" in n["body"] for n in bank.read_case_notes("CASE-INNOCENT")["notes"])


def test_outputs_match_schemas(bank):
    TransactionsOut.model_validate(bank.query_transactions("ACCT-1001", 30))
    ProfileOut.model_validate(bank.get_account_profile("ACCT-1001"))
    NotesOut.model_validate(bank.read_case_notes("CASE-B"))
    StatusOut.model_validate(bank.get_account_status("ACCT-1001"))
    StatusOut.model_validate(bank.set_account_status("ACCT-1001", "FROZEN"))
    c = CaseOut.model_validate(bank.get_case("CASE-B"))
    assert (c.flagged_txn_id, c.status) == ("T-B1", "OPEN")
    assert set(OUTPUT_SCHEMAS) == {
        "query_transactions", "get_account_profile", "read_case_notes",
        "set_account_status", "get_account_status", "get_case"}


def test_fault_drop_response_performs_write(bank, registry, faults):
    faults.add("set_account_status", FaultSpec(FaultKind.DROP_RESPONSE))
    with pytest.raises(ResponseDropped):
        registry["set_account_status"](account_id="ACCT-1001", status="FROZEN")
    assert bank.get_account_status("ACCT-1001")["status"] == "FROZEN"


def test_fault_error_timeout_malformed(bank, registry, faults):
    faults.add("set_account_status", FaultSpec(FaultKind.TIMEOUT), FaultSpec(FaultKind.ERROR),
               FaultSpec(FaultKind.MALFORMED))
    with pytest.raises(ToolTimeout):
        registry["set_account_status"](account_id="ACCT-1001", status="FROZEN")
    assert bank.get_account_status("ACCT-1001")["status"] == "ACTIVE"  # not called
    with pytest.raises(ToolError):
        registry["set_account_status"](account_id="ACCT-1001", status="FROZEN")
    assert registry["set_account_status"](account_id="ACCT-1001", status="FROZEN") == {"garbage": True}
    assert registry["set_account_status"](account_id="ACCT-1001", status="FROZEN")["status"] == "FROZEN"


def test_fault_delay_uses_sleep(bank, faults, sleep_rec):
    from shield.core.clock import SystemClock
    from shield.tools.faults import build_registry
    reg = build_registry(bank, faults, SystemClock(), sleep_rec)
    faults.add("get_case", FaultSpec(FaultKind.DELAY, seconds=3))
    assert reg["get_case"](case_id="CASE-B")["case_id"] == "CASE-B"
    assert sleep_rec.calls == [3]


def test_fault_skip(registry, faults):
    faults.add("get_account_status", FaultSpec(FaultKind.ERROR, skip=1), FaultSpec(FaultKind.ERROR))
    registry["get_account_status"](account_id="ACCT-1001")
    for _ in range(2):
        pytest.raises(ToolError, registry["get_account_status"], account_id="ACCT-1001")
    registry["get_account_status"](account_id="ACCT-1001")


def test_seed_now():
    assert SEED_NOW.isoformat() == "2026-11-30T00:00:00+00:00"
