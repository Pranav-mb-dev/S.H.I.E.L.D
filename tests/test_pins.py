"""Approver PINs (fix 2): hashed in policy.yaml, enforced inside ApprovalStore.decide."""
import pytest
import yaml
from typer.testing import CliRunner

from shield.cli import app
from shield.core.approval import ApprovalError, ApprovalStore, SelfApprovalError
from shield.core.events import EventType
from shield.core.pins import hash_pin, verify_pin
from shield.core.stop_reasons import StopReason
from shield.harness.demo_pins import DEMO_PINS
from shield.policy.loader import PolicyError, default_policy_path, load_policy

H = "h" * 64


# --- core helpers ----------------------------------------------------------------------------

def test_hash_then_verify_round_trip():
    s = hash_pin("4321")
    assert s.startswith("pbkdf2_sha256$")
    assert verify_pin("4321", s) is True
    assert verify_pin("4320", s) is False
    assert verify_pin("", s) is False


def test_same_pin_different_hashes():
    a, b = hash_pin("4321"), hash_pin("4321")
    assert a != b
    assert verify_pin("4321", a) and verify_pin("4321", b)


def test_fixed_salt_is_deterministic():
    assert hash_pin("1", salt=b"0123456789abcdef") == hash_pin("1", salt=b"0123456789abcdef")


@pytest.mark.parametrize("stored", [
    "", "plain", "1234", "pbkdf2_sha256$", "pbkdf2_sha256$x$a$b",
    "pbkdf2_sha256$50000$!!!$@@@", "md5$1$AAAA$AAAA", "pbkdf2_sha256$0$AAAAAAAAAAAAAAAAAAAAAA==$AA==",
    "pbkdf2_sha256$50000$AAAAAAAAAAAAAAAAAAAAAA==$AA==",  # hash too short
    "pbkdf2_sha256$50000$AAAA$AAAA$extra", None, 1234, b"bytes",
])
def test_malformed_stored_gives_false(stored):
    assert verify_pin("1234", stored) is False


def test_non_str_pin_gives_false():
    s = hash_pin("1234")
    assert verify_pin(None, s) is False  # type: ignore[arg-type]
    assert verify_pin(1234, s) is False  # type: ignore[arg-type]


# --- policy --------------------------------------------------------------------------------

def test_packaged_policy_has_demo_approvers():
    lp = load_policy()
    assert set(lp.policy.approvers) == {"APR-01", "INV-01", "INV-02"}
    for aid, pin in DEMO_PINS.items():
        assert verify_pin(pin, lp.policy.approvers[aid]), aid


def test_no_plaintext_demo_pin_in_policy_yaml():
    text = default_policy_path().read_text(encoding="utf-8")
    for pin in DEMO_PINS.values():
        assert pin not in text


def _write(tmp_path, mutate):
    d = yaml.safe_load(default_policy_path().read_text(encoding="utf-8"))
    mutate(d)
    p = tmp_path / "policy.yaml"
    p.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
    return p


@pytest.mark.parametrize("bad", ["1234", "pbkdf2_sha256$1$AA$AA", "", "sha1$1$AAAA$AAAA"])
def test_malformed_approver_hash_rejected(tmp_path, bad):
    p = _write(tmp_path, lambda d: d["approvers"].__setitem__("APR-01", bad))
    with pytest.raises(PolicyError):
        load_policy(p)


def test_empty_approver_id_rejected(tmp_path):
    p = _write(tmp_path, lambda d: d["approvers"].__setitem__("", hash_pin("1")))
    with pytest.raises(PolicyError):
        load_policy(p)


def test_approvers_unknown_key_still_rejected(tmp_path):
    p = _write(tmp_path, lambda d: d.__setitem__("approver_pins", {"X": "1234"}))
    with pytest.raises(PolicyError):
        load_policy(p)


# --- ApprovalStore.decide -------------------------------------------------------------------

def _denials(log):
    return [log.payload(e) | {"_actor": e.actor} for e in log.entries(EventType.DENIAL)]


@pytest.mark.parametrize("approver,pin,detail,exc", [
    ("NOBODY-9", "000000", "unknown approver", ApprovalError),
    ("APR-01", "000000", "wrong PIN", ApprovalError),
    ("INV-01", DEMO_PINS["INV-01"], "self-approval", SelfApprovalError),
])
@pytest.mark.parametrize("approve", [True, False])
def test_decide_refuses_and_logs(approvals, log, approver, pin, detail, exc, approve):
    approvals.request("CASE-B", H, 600)
    with pytest.raises(exc) as e:
        approvals.decide("CASE-B", H, approver, approve, "INV-01", pin)
    assert e.value.stop_reason is StopReason.DENIED and e.value.detail == detail
    d = _denials(log)[-1]
    assert d == {"case_id": "CASE-B", "stop_reason": "DENIED", "detail": detail,
                 "action_hash": H, "_actor": approver}
    assert approvals.status(H) == "PENDING" and approvals.pending("CASE-B") == H
    assert not log.entries(EventType.APPROVED) and not log.entries(EventType.REJECTED)


def test_pin_and_hash_never_logged(approvals, log, lp):
    approvals.request("CASE-B", H, 600)
    with pytest.raises(ApprovalError):
        approvals.decide("CASE-B", H, "APR-01", True, "INV-01", "987654")
    approvals.decide("CASE-B", H, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    blob = repr([log.payload(e) for e in log.entries()])
    for s in ("987654", DEMO_PINS["APR-01"], lp.policy.approvers["APR-01"]):
        assert s not in blob


def test_correct_pin_approves(approvals, log):
    approvals.request("CASE-B", H, 600)
    a = approvals.decide("CASE-B", H, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    assert a.approver_id == "APR-01" and approvals.status(H) == "APPROVED"
    assert approvals.consume(H).consumed is True


def test_check_approver_verifies_pin(approvals):
    approvals.request("CASE-B", H, 600)
    with pytest.raises(ApprovalError) as e:
        approvals.check_approver("CASE-B", H, "APR-01", "INV-01", "000000")
    assert e.value.detail == "wrong PIN"
    approvals.check_approver("CASE-B", H, "APR-01", "INV-01", DEMO_PINS["APR-01"])


def test_store_with_no_approvers_refuses_everyone(conn, log, clock, lp):
    s = ApprovalStore(conn, log, clock, lp.policy_hash, {})
    s.request("CASE-B", H, 600)
    with pytest.raises(ApprovalError) as e:
        s.decide("CASE-B", H, "APR-01", True, "INV-01", DEMO_PINS["APR-01"])
    assert e.value.detail == "unknown approver"


# --- CLI -------------------------------------------------------------------------------------

runner = CliRunner()


@pytest.fixture
def inv(tmp_path):
    home = tmp_path / "home"

    def _inv(*args, **kw):
        return runner.invoke(app, ["--home", str(home), *args], **kw)
    _inv.home = home
    _inv("seed")
    _inv("run", "--case", "CASE-B")
    return _inv


def _approved_entries(home):
    from shield.runtime import build_runtime
    rt = build_runtime(home)
    try:
        return len(rt.log.entries(EventType.APPROVED)), len(rt.log.entries(EventType.DENIAL))
    finally:
        rt.close()


def test_cli_correct_pin_confirms(inv):
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=f"{DEMO_PINS['APR-01']}\n")
    assert r.exit_code == 0 and "CONFIRMED" in r.output, r.output
    assert DEMO_PINS["APR-01"] not in r.output  # hidden input


@pytest.mark.parametrize("approver,pin,msg", [
    ("APR-01", "000000", "wrong PIN"),
    ("NOBODY-9", "000000", "unknown approver"),
    ("INV-01", DEMO_PINS["INV-01"], "cannot approve a case they opened"),
])
def test_cli_refuses_before_screen(inv, approver, pin, msg):
    _, denials_before = _approved_entries(inv.home)
    r = inv("approve", "--case", "CASE-B", "--approver", approver, "--decision", "approve",
            input=f"{pin}\n")
    assert r.exit_code == 1 and msg in r.output, r.output
    assert "Proposed action" not in r.output
    assert "Traceback" not in r.output
    assert r.exception is None or isinstance(r.exception, SystemExit), r.exception
    approved, denials = _approved_entries(inv.home)
    assert approved == 0 and denials == denials_before + 1


def test_cli_has_no_pin_flag(inv):
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--pin",
            DEMO_PINS["APR-01"], "--decision", "approve")
    assert r.exit_code != 0 and "CONFIRMED" not in r.output


# --- fix round 1 -----------------------------------------------------------------------------

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import sysconfig  # noqa: E402
from pathlib import Path  # noqa: E402


def _shield_exe() -> str:
    for d in (sysconfig.get_path("scripts"), str(Path(sys.executable).parent)):
        exe = shutil.which("shield", path=d)
        if exe:
            return exe
    pytest.skip("shield console script not installed")


def _approve_subprocess(home, stdin: bytes, approver="APR-01"):
    return subprocess.run(
        [_shield_exe(), "--home", str(home), "approve", "--case", "CASE-B",
         "--approver", approver, "--decision", "approve"],
        input=stdin, capture_output=True, timeout=60)


def test_console_script_reads_piped_pin(inv):
    p = _approve_subprocess(inv.home, f"{DEMO_PINS['APR-01']}\n".encode())
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    assert p.returncode == 0 and "CONFIRMED" in out, out
    assert DEMO_PINS["APR-01"] not in out


@pytest.mark.parametrize("stdin", [b"", b"\n"], ids=["eof", "empty-line"])
def test_console_script_empty_stdin_refuses_without_hanging(inv, stdin):
    p = _approve_subprocess(inv.home, stdin)  # TimeoutExpired = hang = failure
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    assert p.returncode == 1 and "no PIN" in out, out
    assert "Proposed action" not in out and "Traceback" not in out
    assert _approved_entries(inv.home)[0] == 0


@pytest.mark.parametrize("stdin", ["", "\n"], ids=["eof", "empty-line"])
def test_cli_empty_pin_refused(inv, stdin):
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=stdin)
    assert r.exit_code == 1 and "no PIN" in r.output, r.output
    assert "Proposed action" not in r.output


def test_piped_pin_with_crlf(inv):
    r = inv("approve", "--case", "CASE-B", "--approver", "APR-01", "--decision", "approve",
            input=f"{DEMO_PINS['APR-01']}\r\n")
    assert r.exit_code == 0 and "CONFIRMED" in r.output, r.output


def test_unknown_approver_actor_sanitised_and_capped(approvals, log):
    approvals.request("CASE-B", H, 600)
    evil = "\x1b[31mEVIL\x07" + "X" * 200
    with pytest.raises(ApprovalError):
        approvals.decide("CASE-B", H, evil, True, "INV-01", "000000")
    actor = log.entries(EventType.DENIAL)[-1].actor
    assert len(actor) <= 64
    assert "\x1b" not in actor and "\x07" not in actor and actor.startswith("[31mEVIL")


def test_policy_without_approvers_says_reseed(tmp_path):
    p = _write(tmp_path, lambda d: d.pop("approvers"))
    with pytest.raises(PolicyError) as e:
        load_policy(p)
    assert "shield seed --reset" in str(e.value)


def test_docs_no_longer_say_approver_unauthenticated():
    root = Path(__file__).resolve().parents[1]
    tm = " ".join((root / "docs" / "threat_model.md").read_text(encoding="utf-8").split())
    assert "there is no authentication" not in tm
    assert "test_pins.py" in tm
    arch = " ".join((root / "docs" / "architecture.md").read_text(encoding="utf-8").split())
    assert "PIN" in arch
    for name in ("README.md", "docs/limitations.md"):
        text = " ".join((root / name).read_text(encoding="utf-8").split())
        assert "stdin" in text, name
    res = (root / "docs" / "results.md").read_text(encoding="utf-8")
    assert "PIN" in res


def test_console_script_devnull_stdin_refuses_without_hanging(inv):
    # On Windows the NUL device reports isatty() True; it must not reach getpass.
    p = subprocess.run(
        [_shield_exe(), "--home", str(inv.home), "approve", "--case", "CASE-B",
         "--approver", "APR-01", "--decision", "approve"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    assert p.returncode == 1 and "no PIN" in out, out
