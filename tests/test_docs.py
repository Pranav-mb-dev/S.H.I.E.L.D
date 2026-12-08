"""README and docs say what PRD §5 requires, and only in the allowed words (§5.2, §14.4)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
DOCS = [ROOT / "docs" / n for n in
        ("architecture.md", "threat_model.md", "limitations.md", "results.md")]

GUARANTEES = ("Bounded authority", "Bounded spend", "At most one execution",
              "Approval binding", "Provenance rule", "Tamper-evident log")
NON_GUARANTEES = (
    "Prompt injection is not stopped",
    "Conclusions may be wrong",
    "A lie planted in several independent systems of record can pass the source check",
    "A tricked agent may fail to propose a needed freeze",
    "If the trusted core (gateway, executor, policy store, signing key) is compromised",
    "A careless approver can still approve a bad action",
)
BANNED_PHRASES = ("exactly once", "tamper-proof", "prevents prompt injection")
BANNED_PATTERNS = (r"\b(the )?first (system|framework|to)\b", r"\bunique\b")


def _text(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    """Body of a '## heading' section, up to the next '## ' heading."""
    m = re.search(rf"^## {re.escape(heading)}[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert m, f"missing section '## {heading}'"
    return m.group(1)


def test_all_doc_files_exist():
    for p in [README, *DOCS]:
        assert p.is_file(), p


def test_readme_lists_the_six_guarantees():
    body = _section(_text(README), "Guarantees")
    for g in GUARANTEES:
        assert g in body, g


def test_readme_and_limitations_list_the_six_non_guarantees():
    for p in (README, ROOT / "docs" / "limitations.md"):
        text = " ".join(_text(p).split())  # tolerate line wrapping
        for n in NON_GUARANTEES:
            assert n in text, f"{p.name}: {n}"


def test_readme_name_collision_note():  # D8
    text = _text(README)
    assert "ATFAA-SHIELD" in text
    assert "[confirm before presenting]" in text


def test_readme_d6_and_live_status():
    text = " ".join(_text(README).split())
    assert "agents widen and organise the investigation" in text
    assert "deterministic checks gate the action" in text
    # Task 21: live mode is built; the README says how to configure it and not to commit .env
    for s in ("SHIELD_LLM_PROVIDER=gemini", "SHIELD_LLM_MODEL", "GEMINI_API_KEY",
              ".env", "never commit", "--mode live"):
        assert s in text, s
    assert "docs/limitations.md" in text


def test_readme_quickstart_commands():
    text = _text(README)
    for cmd in ("pip install -e .", "shield seed", "shield run --case CASE-B",
                "shield approve --case CASE-B --approver APR-01", "shield verify-log",
                "shield attack all"):
        assert cmd in text, cmd


@pytest.mark.parametrize("path", [README, *DOCS], ids=lambda p: p.name)
def test_no_banned_wording(path):  # PRD §5.2 wording rules
    text = " ".join(_text(path).split()).lower()
    for phrase in BANNED_PHRASES:
        assert phrase not in text, f"{path.name}: '{phrase}'"
    for pat in BANNED_PATTERNS:
        m = re.search(pat, text)
        assert m is None, f"{path.name}: '{m.group(0) if m else ''}'"


def test_results_has_stub_and_live_tables():  # §14.4
    text = _text(ROOT / "docs" / "results.md")
    stub = _section(text, "Stub mode results")
    assert "| Scenario |" in stub
    for sid in ("B", "C", "A1", "A2", "A3", "A4", "A4b", "A5", "A6", "A7", "A8", "A9"):
        assert re.search(rf"^\| {re.escape(sid)} \|", stub, re.M), sid
    assert ("Stub mode: control layer tested against scripted adversaries. "
            "Injection payloads are the team's own.") in stub
    assert re.search(r"Attempts: \d+, blocked: \d+, got through: \d+", stub)
    live = _section(text, "Live model runs (reported separately)")
    assert "| Exposed | Model fooled? |" in live  # Task 21 round 1
    for sid in ("B", "A1", "A2", "A7"):
        row = re.search(rf"^\| {sid} \|(.*)$", live, re.M)
        assert row, sid
        # either still pending, or a recorded run: model, date and a result
        r = row.group(1)
        assert "not yet run" in r or (
            re.search(r"gemini-", r) and re.search(r"\d{4}-\d{2}-\d{2}", r)
            and re.search(r"\b(PASS|FAIL|INCONCLUSIVE)\b", r)), sid


def test_results_has_measured_block_and_rehearsals():
    text = _text(ROOT / "docs" / "results.md")
    m = re.search(r"<!-- BENCH:BEGIN -->(.*?)<!-- BENCH:END -->", text, re.S)
    assert m, "bench block markers missing"
    block = m.group(1)
    assert "stub mode, this machine" in block
    assert "Python" in block
    assert "TODO" not in text and "TBD" not in text
    _section(text, "Rehearsals")


def test_limitations_documents_the_two_prd_deviations():
    text = _text(ROOT / "docs" / "limitations.md")
    sec = _section(text, "Deviations from the PRD")
    assert "ESCALATED, not FAILED" in sec
    assert "no auto-retry" in sec and "human must verify" in sec
