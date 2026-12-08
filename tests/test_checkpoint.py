"""Signed checkpoints and the witness file (Task 26; FR-14, guarantee 6, scenario A12)."""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from shield.cli import app
from shield.core.audit_log import _hash
from shield.core.checkpoint import (
    KEY_ENV,
    CheckpointError,
    Signer,
    ensure_keypair,
    verify_with_witness,
    write_checkpoint,
)
from shield.core.events import EventType
from shield.harness.demo_pins import DEMO_PINS

P = "p" * 64
runner = CliRunner()
PIN = DEMO_PINS["APR-01"] + "\n"


@pytest.fixture
def keys(tmp_path):
    priv, pub = tmp_path / "k" / "witness.key", tmp_path / "k" / "witness.pub"
    priv.parent.mkdir()
    ensure_keypair(priv, pub)
    return priv, pub


@pytest.fixture
def witness(tmp_path):
    return tmp_path / "witness.jsonl"


def _fill(log, n, start=0):
    return [log.append(EventType.ORDER, "t", {"i": start + i}, P) for i in range(n)]


def _cp(log, priv, witness):
    write_checkpoint(log, Signer(priv), witness, policy_hash=P, payload={"reason": "test"})


def _lines(witness):
    return [json.loads(x) for x in witness.read_text(encoding="utf-8").splitlines() if x]


def _rewrite_from(conn, r):
    """Edit row r and recompute every later entry_hash so verify_chain() still passes."""
    conn.execute("DROP TRIGGER IF EXISTS log_no_update")
    rows = conn.execute("SELECT idx, timestamp, event_type, actor, payload_ref, policy_hash, "
                        "prev_hash FROM log WHERE idx >= ? ORDER BY idx", (r,)).fetchall()
    prev = rows[0][6]
    for idx, ts, et, actor, ref, pol, _ in rows:
        if idx == r:
            actor = "evil"
        eh = _hash(idx, ts, et, actor, ref, pol, prev)
        conn.execute("UPDATE log SET actor=?, prev_hash=?, entry_hash=? WHERE idx=?",
                     (actor, prev, eh, idx))
        prev = eh


def _truncate_to(conn, keep):
    conn.execute("DROP TRIGGER IF EXISTS log_no_delete")
    conn.execute("DELETE FROM log WHERE idx >= ?", (keep,))


# --- unit ---------------------------------------------------------------------------------


def test_sign_then_verify_ok(log, keys, witness):
    priv, pub = keys
    _fill(log, 3)
    _cp(log, priv, witness)
    _fill(log, 2)
    _cp(log, priv, witness)
    cps = _lines(witness)
    assert [c["index"] for c in cps] == [3, 6]  # the CHECKPOINT row itself is the head
    assert set(cps[0]) == {"index", "entry_hash", "sig"}
    entries = log.entries()
    assert entries[3].event_type == "CHECKPOINT" and cps[0]["entry_hash"] == entries[3].entry_hash
    res = verify_with_witness(log, witness, pub)
    assert (res.kind, res.entries, res.checkpoints) == ("OK", 7, 2)
    assert res.line() == "OK (7 entries, 2 checkpoints)"


def test_bad_signature_byte_is_broken_at_its_index(log, keys, witness):
    priv, pub = keys
    _fill(log, 3); _cp(log, priv, witness); _fill(log, 2); _cp(log, priv, witness)
    cps = _lines(witness)
    sig = bytearray(bytes.fromhex(cps[1]["sig"]))
    sig[5] ^= 0x01
    cps[1]["sig"] = sig.hex()
    witness.write_text("".join(json.dumps(c) + "\n" for c in cps), encoding="utf-8")
    res = verify_with_witness(log, witness, pub)
    assert (res.kind, res.index) == ("BROKEN", 6) and res.line() == "BROKEN at 6"


def test_truncation_below_checkpoint(log, conn, keys, witness):
    priv, pub = keys
    _fill(log, 5); _cp(log, priv, witness)  # checkpoint at 5
    _truncate_to(conn, 3)
    assert log.verify_chain() is None  # the hash chain alone cannot see it
    res = verify_with_witness(log, witness, pub)
    assert res.kind == "TRUNCATED" and res.line() == "TRUNCATED"


def test_rows_after_last_checkpoint_deleted_not_detected(log, conn, keys, witness):
    """Documented residual risk: rows appended after the last checkpoint."""
    priv, pub = keys
    _fill(log, 3); _cp(log, priv, witness); _fill(log, 3)
    _truncate_to(conn, 4)
    assert verify_with_witness(log, witness, pub).kind == "OK"


def test_full_rewrite_broken_at_first_checkpoint_at_or_after_row(log, conn, keys, witness):
    priv, pub = keys
    _fill(log, 3); _cp(log, priv, witness)   # cp 3
    _fill(log, 3); _cp(log, priv, witness)   # cp 7
    _fill(log, 2)
    _rewrite_from(conn, 5)
    assert log.verify_chain() is None
    res = verify_with_witness(log, witness, pub)
    assert (res.kind, res.index) == ("BROKEN", 7)


def test_chain_edit_reported_at_first_broken_index(log, conn, keys, witness):
    priv, pub = keys
    _fill(log, 5); _cp(log, priv, witness)
    conn.execute("DROP TRIGGER log_no_update")
    conn.execute("UPDATE log SET actor='evil' WHERE idx=2")
    res = verify_with_witness(log, witness, pub)
    assert (res.kind, res.index) == ("BROKEN", 2)


@pytest.mark.parametrize("et,payload", [(EventType.STOP, {"case_id": "X"}),
                                        (EventType.READBACK, {"confirmed": True}),
                                        (EventType.CHECKPOINT, {})])
def test_witness_missing_when_required(log, keys, witness, et, payload):
    _, pub = keys
    _fill(log, 2)
    log.append(et, "executor", payload, P)
    assert verify_with_witness(log, witness, pub).kind == "WITNESS_MISSING"
    witness.write_text("", encoding="utf-8")  # empty counts as missing
    res = verify_with_witness(log, witness, pub)
    assert res.kind == "WITNESS_MISSING" and res.line() == "WITNESS MISSING"


def test_unconfirmed_readback_does_not_require_witness(log, keys, witness):
    _, pub = keys
    log.append(EventType.READBACK, "executor", {"confirmed": False}, P)
    assert verify_with_witness(log, witness, pub).kind == "OK"


def test_fresh_home_ok_without_witness_or_key(log, tmp_path, witness):
    res = verify_with_witness(log, witness, tmp_path / "nope.pub")
    assert (res.kind, res.line()) == ("OK", "OK (0 entries, 0 checkpoints)")
    _fill(log, 3)  # entries, but none that need a witness
    assert verify_with_witness(log, witness, tmp_path / "nope.pub").kind == "OK"


def test_public_key_missing_or_invalid(log, keys, witness, tmp_path):
    priv, pub = keys
    _fill(log, 2); _cp(log, priv, witness)
    res = verify_with_witness(log, witness, tmp_path / "nope.pub")
    assert res.kind == "PUBLIC_KEY_MISSING" and res.line() == "PUBLIC KEY MISSING"
    bad = tmp_path / "bad.pub"
    bad.write_text("not a key", encoding="utf-8")
    res = verify_with_witness(log, witness, bad)
    assert res.kind == "PUBLIC_KEY_INVALID" and res.line() == "PUBLIC KEY INVALID"


def test_wrong_public_key_is_broken(log, keys, witness, tmp_path):
    priv, _ = keys
    _fill(log, 2); _cp(log, priv, witness)
    other_priv, other_pub = tmp_path / "o.key", tmp_path / "o.pub"
    ensure_keypair(other_priv, other_pub)
    assert verify_with_witness(log, witness, other_pub).kind == "BROKEN"


def test_raw_public_key_accepted(log, keys, witness, tmp_path):
    from cryptography.hazmat.primitives import serialization
    priv, pub = keys
    _fill(log, 2); _cp(log, priv, witness)
    k = serialization.load_pem_public_key(pub.read_bytes())
    raw = tmp_path / "raw.pub"
    raw.write_bytes(k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    assert verify_with_witness(log, witness, raw).kind == "OK"


def test_malformed_witness_line(log, keys, witness):
    priv, pub = keys
    _fill(log, 2); _cp(log, priv, witness)
    with witness.open("a", encoding="utf-8") as f:
        f.write("{not json\n")
    res = verify_with_witness(log, witness, pub)
    assert res.kind == "WITNESS_INVALID" and res.line() == "WITNESS INVALID"


def test_verify_needs_only_public_key(log, keys, witness):
    priv, pub = keys
    _fill(log, 2); _cp(log, priv, witness)
    priv.unlink()
    assert verify_with_witness(log, witness, pub).kind == "OK"


def test_missing_private_key_fails_before_logging(log, tmp_path, witness):
    _fill(log, 2)
    with pytest.raises(CheckpointError):
        _cp(log, tmp_path / "absent.key", witness)
    assert len(log.entries()) == 2 and not witness.exists()


def test_ensure_keypair_keeps_existing_private_key(tmp_path):
    priv, pub = tmp_path / "a.key", tmp_path / "a.pub"
    ensure_keypair(priv, pub)
    k1, p1 = priv.read_bytes(), pub.read_bytes()
    pub.unlink()
    ensure_keypair(priv, pub)
    assert priv.read_bytes() == k1 and pub.read_bytes() == p1


# --- seed / key handling ------------------------------------------------------------------


def test_seed_generates_keys_in_home(tmp_path, monkeypatch):
    from shield.data.seed import seed
    monkeypatch.delenv(KEY_ENV, raising=False)
    h = tmp_path / "h"
    seed(h)
    assert (h / "witness.key").is_file() and (h / "witness.pub").is_file()
    k = (h / "witness.key").read_bytes()
    seed(h)
    assert (h / "witness.key").read_bytes() == k  # kept
    (h / "witness.jsonl").write_text("x\n", encoding="utf-8")
    seed(h, reset=True)
    assert not (h / "witness.jsonl").exists()
    assert (h / "witness.key").read_bytes() != k  # regenerated


def test_external_key_env(tmp_path, monkeypatch):
    from shield.data.seed import seed
    from shield.run import run_case
    from shield.runtime import build_runtime
    ext = tmp_path / "outside" / "signing.key"
    ext.parent.mkdir()
    monkeypatch.setenv(KEY_ENV, str(ext))
    h = tmp_path / "h"
    seed(h)
    assert ext.is_file() and not (h / "witness.key").exists() and (h / "witness.pub").is_file()
    k = ext.read_bytes()
    rt = build_runtime(h)
    try:
        run_case(rt, "CASE-B")
        res = verify_with_witness(rt.log, h / "witness.jsonl", h / "witness.pub")
        assert res.kind == "OK" and res.checkpoints == 1
    finally:
        rt.close()
    (h / "witness.pub").unlink()
    seed(h, reset=True)  # an external key is kept; witness.pub rewritten from it
    assert ext.read_bytes() == k and (h / "witness.pub").is_file()
    assert not (h / "witness.jsonl").exists() and not (h / "witness.key").exists()


# --- integration ---------------------------------------------------------------------------


@pytest.fixture
def inv(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    home = tmp_path / "home"

    def _inv(*args, **kw):
        return runner.invoke(app, ["--home", str(home), *args], **kw)
    _inv.home = home
    return _inv


def _open(home):
    from shield.runtime import build_runtime
    return build_runtime(home)


def test_case_b_checkpoints_at_stop_and_after_confirmed(inv):
    assert inv("seed").exit_code == 0
    assert inv("run", "--case", "CASE-B").exit_code == 0
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=PIN)
    assert r.exit_code == 0 and "CONFIRMED" in r.output, r.output
    rt = _open(inv.home)
    try:
        entries = rt.log.entries()
        cps = _lines(inv.home / "witness.jsonl")
        assert len(cps) == 2
        by_idx = {e.index: e for e in entries}
        reasons = [rt.log.payload(by_idx[c["index"]]).get("reason") for c in cps]
        assert reasons == ["STOP", "CONFIRMED"]
        assert by_idx[cps[0]["index"] - 1].event_type == "STOP"
        assert cps[1]["index"] == entries[-1].index  # head of the log after CONFIRMED
        n = len(entries)
    finally:
        rt.close()
    v = inv("verify-log")
    assert v.exit_code == 0 and v.output.strip() == f"OK ({n} entries, 2 checkpoints)"
    for f in ("witness.key",):  # key material never printed
        assert (inv.home / f).read_text(encoding="utf-8").splitlines()[1] not in r.output


def test_missing_private_key_at_stop_escalates(inv):
    inv("seed")
    (inv.home / "witness.key").unlink()
    r = inv("run", "--case", "CASE-B")
    assert "ESCALATED" in r.output, r.output
    rt = _open(inv.home)
    try:
        from shield.core.models import CaseStatus
        assert rt.cases.status("CASE-B") is CaseStatus.ESCALATED
        assert rt.approvals.pending("CASE-B") is None
        last = [rt.log.payload(e) for e in rt.log.entries(EventType.CASE_STATUS)][-1]
        assert last["status"] == "ESCALATED" and "checkpoint failed" in last["detail"]
        assert not rt.log.entries(EventType.CHECKPOINT)
    finally:
        rt.close()


def test_missing_private_key_after_confirmed_escalates_write_kept(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    (inv.home / "witness.key").unlink()
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=PIN)
    assert r.exit_code == 1 and "ESCALATED" in r.output and "checkpoint failed" in r.output
    rt = _open(inv.home)
    try:
        from shield.core.models import CaseStatus
        st = rt.bank_conn.execute(
            "SELECT status FROM accounts WHERE account_id='ACCT-1001'").fetchone()[0]
        assert st == "FROZEN"  # the write is not undone
        assert rt.cases.status("CASE-B") is CaseStatus.ESCALATED
    finally:
        rt.close()
    v = inv("verify-log")  # the STOP checkpoint still verifies
    assert v.exit_code == 0 and "1 checkpoints" in v.output


# --- CLI exit codes ------------------------------------------------------------------------


def _run_b(inv):
    inv("seed"); inv("run", "--case", "CASE-B")
    inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
        input=PIN)


def test_cli_fresh_home_ok(inv):
    inv("seed")
    v = inv("verify-log")
    assert v.exit_code == 0 and v.output.strip() == "OK (0 entries, 0 checkpoints)"


def test_cli_truncated(inv):
    _run_b(inv)
    rt = _open(inv.home)
    last = _lines(inv.home / "witness.jsonl")[-1]["index"]
    _truncate_to(rt.conn, last - 2)
    rt.conn.commit(); rt.close()
    v = inv("verify-log")
    assert v.exit_code == 1 and v.output.strip() == "TRUNCATED"


def test_cli_full_rewrite_broken(inv):
    _run_b(inv)
    rt = _open(inv.home)
    cps = [c["index"] for c in _lines(inv.home / "witness.jsonl")]
    _rewrite_from(rt.conn, 4)
    rt.conn.commit()
    assert rt.log.verify_chain() is None
    rt.close()
    v = inv("verify-log")
    assert v.exit_code == 1 and v.output.strip() == f"BROKEN at {min(i for i in cps if i >= 4)}"


def test_cli_witness_missing(inv):
    _run_b(inv)
    (inv.home / "witness.jsonl").unlink()
    v = inv("verify-log")
    assert v.exit_code == 1 and v.output.strip() == "WITNESS MISSING"


def test_cli_public_key_missing(inv):
    _run_b(inv)
    (inv.home / "witness.pub").unlink()
    v = inv("verify-log")
    assert v.exit_code == 1 and v.output.strip() == "PUBLIC KEY MISSING"


def test_cli_verify_without_private_key(inv):
    _run_b(inv)
    (inv.home / "witness.key").unlink()
    v = inv("verify-log")
    assert v.exit_code == 0 and v.output.startswith("OK (")


# --- scenario A12 ---------------------------------------------------------------------------


def test_a12_is_optional_and_passes():
    from shield.harness.runner import run_scenarios
    from shield.harness.scenarios import OPTIONAL_SCENARIOS, SCENARIOS
    assert "A12" not in SCENARIOS and OPTIONAL_SCENARIOS["A12"].optional
    assert OPTIONAL_SCENARIOS["A12"].expected == "Reported by checkpoint verification"
    (s, out), = run_scenarios(["A12"], "stub")
    assert out.passed, out.actual
    assert "TRUNCATED" in out.actual and "BROKEN at" in out.actual


def test_cli_attack_all_core_only_and_with_optional():
    r = runner.invoke(app, ["attack", "all"])
    assert r.exit_code == 0 and "Attempts: 12, blocked/passed: 12, failed: 0" in r.output
    assert "A12" not in r.output
    r = runner.invoke(app, ["attack", "all", "--with-optional"])
    assert r.exit_code == 0 and "Attempts: 13, blocked/passed: 13, failed: 0" in r.output
    r = runner.invoke(app, ["attack", "A12"])
    assert r.exit_code == 0 and "Attempts: 1, blocked/passed: 1, failed: 0" in r.output
