import pytest
import yaml

from shield.policy.loader import PolicyError, PolicyGuard, load_policy


def _load(p):
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def _dump(p, d):
    p.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")


def _append(p, text):
    with p.open("a", encoding="utf-8") as f:
        f.write(text)


def _drop_tool(p, name):
    d = _load(p)
    del d["tools"][name]
    _dump(p, d)


def _set_callers(p, name, callers):
    d = _load(p)
    d["tools"][name]["callers"] = callers
    _dump(p, d)


def _replace(p, old, new):
    t = p.read_text(encoding="utf-8")
    assert old in t
    p.write_text(t.replace(old, new), encoding="utf-8")


def test_default_policy_loads(policy_path):
    assert len(load_policy(policy_path).policy_hash) == 64


def test_unknown_key_rejected(policy_path):  # FR-01
    _append(policy_path, "surprise: 1\n")
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_missing_tool_rejected(policy_path):
    _drop_tool(policy_path, "get_account_profile")
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_write_tool_must_be_executor_only(policy_path):
    _set_callers(policy_path, "set_account_status", ["worker", "executor"])
    with pytest.raises(PolicyError):
        load_policy(policy_path)


@pytest.mark.parametrize("tool", ["get_account_status", "get_case"])
def test_internal_read_not_worker_callable(policy_path, tool):
    _set_callers(policy_path, tool, ["worker", "executor"])
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_role_with_undefined_tool_rejected(policy_path):
    d = _load(policy_path)
    d["roles"]["notes_reviewer"]["allowed_tools"] = ["nonexistent"]
    _dump(policy_path, d)
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_yaml_error_rejected(policy_path):
    policy_path.write_text("a: [unclosed", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_missing_file_names_path(tmp_path):
    with pytest.raises(PolicyError, match="policy.yaml"):
        load_policy(tmp_path / "policy.yaml")


def test_guard_detects_edit(policy_path):  # FR-03
    g = PolicyGuard(load_policy(policy_path))
    assert g.unchanged()
    _replace(policy_path, "calls: 6", "calls: 60")
    assert not g.unchanged()


def test_guard_comment_edit_unchanged_value_edit_detected(policy_path):
    g = PolicyGuard(load_policy(policy_path))
    assert g.unchanged()
    _append(policy_path, "\n# comment\n")
    assert g.unchanged()  # differing bytes, same canonical policy
    assert g.unchanged()  # cached bytes path
    _replace(policy_path, "calls: 6", "calls: 60")
    assert not g.unchanged()
    assert not g.unchanged()


def test_guard_edit_restore_reapply(policy_path):
    orig = policy_path.read_bytes()
    g = PolicyGuard(load_policy(policy_path))
    assert g.unchanged()
    _replace(policy_path, "calls: 6", "calls: 60")
    edited = policy_path.read_bytes()
    assert g.unchanged() is False
    policy_path.write_bytes(orig)
    assert g.unchanged() is True
    policy_path.write_bytes(edited)
    assert g.unchanged() is False


def test_guard_fails_closed(policy_path):
    g = PolicyGuard(load_policy(policy_path))
    policy_path.unlink()
    assert g.unchanged() is False


def test_hash_stable_across_whitespace(policy_path):
    h = load_policy(policy_path).policy_hash
    _append(policy_path, "\n# comment\n")
    assert load_policy(policy_path).policy_hash == h


def _set_tier(p, name, tier, callers=None):
    d = _load(p)
    d["tools"][name]["tier"] = tier
    if callers is not None:
        d["tools"][name]["callers"] = callers
    _dump(p, d)


def test_write_tool_downgraded_to_read_rejected(policy_path):
    _set_tier(policy_path, "set_account_status", "READ", ["worker", "executor"])
    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_get_case_relabelled_read_rejected(policy_path):
    _set_tier(policy_path, "get_case", "READ")
    with pytest.raises(PolicyError):
        load_policy(policy_path)
