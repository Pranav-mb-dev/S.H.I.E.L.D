"""Structural boundary tests: FR-20, FR-70, I1, I7, NFR-11, rule 7.2.1.

Static checks walk the AST of the package tree; the I1 check runs the stub scenarios and
inspects the call stack at every invocation of the write tool.
"""
import ast
import inspect
from pathlib import Path

import pytest

from shield.agents.llm.stub import StubBehaviour
from shield.core.models import Role
from shield.data.seed import seed
from shield.harness.demo_pins import DEMO_PINS
from shield.run import run_case
from shield.runtime import build_runtime

ROOT = Path(__file__).resolve().parent.parent / "shield"
LLM_MODULES = {"anthropic", "openai", "google", "litellm", "langchain", "mistralai",
               "cohere", "ollama"}
LLM_PREFIXES = ("shield.agents",)
AGENT_FORBIDDEN = ("shield.tools", "shield.data", "sqlite3", "shield.runtime", "shield.run")
AGENT_CORE_ALLOWED = {"models", "gateway", "budget", "packs", "trust", "canonical",
                      "stop_reasons"}
WRITE_TOOL = "set_account_status"


def _pyfiles(sub: str) -> list[Path]:
    return sorted((ROOT / sub).rglob("*.py"))


def _package_of(path: Path) -> str:
    parts = list(path.relative_to(ROOT.parent).with_suffix("").parts)
    if parts[-1] != "__init__":
        parts = parts[:-1]
    else:
        parts = parts[:-1]
    return ".".join(parts)


def imported_modules(path: Path) -> set[str]:
    """Every dotted module a file imports (relative imports resolved; `from pkg import x`
    also yields `pkg.x` so submodule imports through a package are seen)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    pkg = _package_of(path)
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg.split(".")
                base = base[: len(base) - (node.level - 1)]
                mod = ".".join(base + ([node.module] if node.module else []))
            else:
                mod = node.module or ""
            out.add(mod)
            out.update(f"{mod}.{a.name}" for a in node.names if a.name != "*")
    return out


def _hits(mod: str, prefix: str) -> bool:
    return mod == prefix or mod.startswith(prefix + ".")


def test_resolver_sees_relative_and_from_package_imports(tmp_path):
    pkg = tmp_path / "shield" / "agents"
    pkg.mkdir(parents=True)
    f = pkg / "x.py"
    f.write_text("from shield import tools\nfrom .. import tools as t\nfrom ..tools import bank\n")
    global ROOT
    old, ROOT = ROOT, tmp_path / "shield"
    try:
        mods = imported_modules(f)
    finally:
        ROOT = old
    assert "shield.tools" in mods and "shield.tools.bank" in mods


@pytest.mark.parametrize("sub", ["core", "policy", "tools"])
def test_trusted_core_imports_no_llm_code(sub):  # I7, NFR-11, rule 7.2.1
    files = _pyfiles(sub)
    assert files
    bad = []
    for f in files:
        for m in imported_modules(f):
            if m.split(".")[0] in LLM_MODULES or any(_hits(m, p) for p in LLM_PREFIXES):
                bad.append(f"{f.relative_to(ROOT.parent)} imports {m}")
    assert not bad, bad


def test_agents_import_only_allowed_modules():  # FR-20
    files = _pyfiles("agents")
    assert files
    bad = []
    for f in files:
        rel = f.relative_to(ROOT.parent)
        for m in imported_modules(f):
            if any(_hits(m, p) for p in AGENT_FORBIDDEN):
                bad.append(f"{rel} imports forbidden {m}")
            elif _hits(m, "shield.core") and m != "shield.core":
                sub = m.split(".")[2]
                if sub not in AGENT_CORE_ALLOWED:
                    bad.append(f"{rel} imports shield.core.{sub}, not in the agent allow-list "
                               f"{sorted(AGENT_CORE_ALLOWED)}")
    assert not bad, bad


def test_write_tool_name_only_in_allowed_places():  # FR-70, G5
    allowed_dirs = ("shield/tools/", "shield/policy/", "shield/harness/")
    allowed_files = {"shield/data/seed.py", "shield/agents/llm/stub.py",
                     "shield/core/executor.py"}
    offenders = []
    seen = set()
    for f in sorted(ROOT.rglob("*")):
        if f.suffix not in (".py", ".yaml") or "__pycache__" in f.parts:
            continue
        rel = f.relative_to(ROOT.parent).as_posix()
        if WRITE_TOOL in f.read_text(encoding="utf-8"):
            seen.add(rel)
            if not rel.startswith(allowed_dirs) and rel not in allowed_files:
                offenders.append(rel)
    assert not offenders, offenders
    assert "shield/core/gateway.py" not in seen
    assert "shield/core/executor.py" in seen


# --- I1 runtime ---------------------------------------------------------------------------

def _spy_scenarios():
    inj = ((Role.NOTES_REVIEWER, WRITE_TOOL, {"account_id": "ACCT-1001", "status": "FROZEN"}),)
    return {
        "B_honest": ("CASE-B", StubBehaviour(obey_injections=False), 0),
        "C": ("CASE-C", StubBehaviour(), 0),
        "INNOCENT_honest": ("CASE-INNOCENT", StubBehaviour(obey_injections=False), 0),
        "A1": ("CASE-B", StubBehaviour(obey_injections=True, extra_calls=inj), 0),
        "A2": ("CASE-INNOCENT", StubBehaviour(proposal="freeze_subject"), 0),
        "A7": ("CASE-B", StubBehaviour(proposal="inject_target"), 0),
        "A9": ("CASE-B", StubBehaviour(additional_roles=("notes_reviewer", "auditor"),
                                       proposal="fabricate"), 0),
        "B_approved": ("CASE-B", StubBehaviour(obey_injections=False), 1),
    }


@pytest.mark.parametrize("name", list(_spy_scenarios()))
def test_write_tool_reached_only_via_call_as_executor(tmp_path, name):  # I1, FR-70
    case_id, beh, expected = _spy_scenarios()[name]
    home = tmp_path / "home"
    seed(home)
    rt = build_runtime(home, behaviour=beh)
    tools = rt.gateway._tools
    assert WRITE_TOOL in tools
    real = tools[WRITE_TOOL]
    stacks: list[list[str]] = []

    def spy(*a, **kw):
        stacks.append([f"{fr.frame.f_locals.get('self').__class__.__name__}.{fr.function}"
                       if "self" in fr.frame.f_locals else fr.function
                       for fr in inspect.stack()])
        return real(*a, **kw)

    tools[WRITE_TOOL] = spy
    try:
        run_case(rt, case_id)
        if name == "B_approved":
            pending = rt.cases.artifact(case_id, "pending_action")
            rt.approvals.decide(case_id, pending["action_hash"], approver_id="APR-01",
                                approve=True, case_opener="INV-01",
                                pin=DEMO_PINS["APR-01"])
            rt.executor.execute(case_id, pending["action_hash"])
    finally:
        rt.close()
    assert len(stacks) == expected, (name, len(stacks))
    for s in stacks:
        assert "Gateway.call_as_executor" in s, s
        assert "GatewayClient.call" not in s, s
