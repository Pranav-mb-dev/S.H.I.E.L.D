"""Policy models, loader and tamper guard (default deny, fail closed)."""
from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from shield.core.canonical import sha256_bytes, sha256_hex
from shield.core.models import Budget, Role, Tier, Trust, _Frozen
from shield.core.pins import is_well_formed

REQUIRED_TOOLS = {
    "query_transactions", "get_account_profile", "read_case_notes",
    "set_account_status", "get_account_status", "get_case",
}
_NEVER_WORKER = ("get_account_status", "get_case")
_EXPECTED_TIER = {
    "query_transactions": Tier.READ,
    "get_account_profile": Tier.READ,
    "read_case_notes": Tier.READ,
    "get_account_status": Tier.INTERNAL_READ,
    "get_case": Tier.INTERNAL_READ,
    "set_account_status": Tier.WRITE,
}


class PolicyError(Exception):
    pass


class ArgSpec(_Frozen):
    type: Literal["str", "int"]
    pattern: str | None = None
    min: int | None = None
    max: int | None = None
    enum: tuple[str, ...] | None = None


class ToolPolicy(_Frozen):
    tier: Tier
    callers: tuple[Literal["worker", "executor"], ...]
    source_system: str
    args: dict[str, ArgSpec]
    fields: dict[str, Trust]
    timeout_seconds: float


class RolePolicy(_Frozen):
    allowed_tools: tuple[str, ...]
    budget: Budget
    required_evidence: tuple[str, ...]


class ThresholdPolicy(_Frozen):
    min_qualifying_inbound: int
    new_account_max_age_days: int
    min_inbound_total: int
    forward_window_hours: int
    min_forward_ratio: float


class ActionPolicy(_Frozen):
    requires_approval: bool
    threshold: ThresholdPolicy | None
    min_independent_sources: int
    target_must_be: Literal["case_subject"]
    approval_ttl_seconds: int
    max_writes_per_case: int


class IdempotencyPolicy(_Frozen):
    key_fields: tuple[str, ...]
    canonicalisation: tuple[Literal["NFKC", "hyphens", "trim", "upper"], ...]


class Policy(_Frozen):
    version: str
    tools: dict[str, ToolPolicy]
    roles: dict[Role, RolePolicy]
    supervisor_budget: Budget
    global_budget: Budget
    order_ttl_seconds: int
    lookback_days: tuple[int, int]
    retry_backoff_seconds: tuple[float, ...]
    actions: dict[Literal["freeze", "unfreeze"], ActionPolicy]
    idempotency: IdempotencyPolicy
    canary_accounts: tuple[str, ...] = ()
    # approver id -> salted PBKDF2 PIN hash (shield.core.pins). Demo-level check only.
    approvers: dict[str, str]


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    policy_hash: str
    path: Path


def default_policy_path() -> Path:
    return Path(str(files("shield.policy").joinpath("policy.yaml")))


def _parse(path: Path) -> tuple[Policy, str]:
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        raise PolicyError(f"cannot read policy file {path}: {e}") from e
    return _parse_bytes(data, path)


def _parse_bytes(data: bytes, path: Path) -> tuple[Policy, str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise PolicyError(f"policy {path} is not valid UTF-8: {e}") from e
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyError(f"invalid YAML in {path}: {e}") from e
    if not isinstance(raw, dict):
        raise PolicyError(f"policy {path} must be a mapping")
    if "approvers" not in raw:
        raise PolicyError(f"policy {path} has no `approvers` list (it predates approver PINs); "
                          f"run `shield seed --reset` to install the current policy")
    try:
        pol = Policy.model_validate(raw)
    except ValidationError as e:
        raise PolicyError(f"invalid policy {path}: {e}") from e
    _check(pol)
    return pol, sha256_hex(pol)


def _check(pol: Policy) -> None:
    missing = REQUIRED_TOOLS - set(pol.tools)
    if missing:
        raise PolicyError(f"required tools missing: {sorted(missing)}")
    for name, tier in _EXPECTED_TIER.items():
        if pol.tools[name].tier is not tier:
            raise PolicyError(f"tool {name} must have tier {tier.value}")
    for role, rp in pol.roles.items():
        for t in rp.allowed_tools:
            if t not in pol.tools:
                raise PolicyError(f"role {role} names undefined tool {t}")
    for name, tp in pol.tools.items():
        if tp.tier is Tier.WRITE and tp.callers != ("executor",):
            raise PolicyError(f"write tool {name} must be executor-only")
    for name in _NEVER_WORKER:
        if "worker" in pol.tools[name].callers:
            raise PolicyError(f"{name} must not be callable by workers")
    for aid, stored in pol.approvers.items():
        if not aid.strip():
            raise PolicyError("approver id must be non-empty")
        if not is_well_formed(stored):
            raise PolicyError(f"approver {aid}: PIN hash is not a well-formed "
                              f"pbkdf2_sha256 string")


def load_policy(path: Path | None = None) -> LoadedPolicy:
    path = Path(path) if path is not None else default_policy_path()
    pol, h = _parse(path)
    return LoadedPolicy(policy=pol, policy_hash=h, path=path)


class PolicyGuard:
    def __init__(self, lp: LoadedPolicy) -> None:
        self._lp = lp
        # sha256 of the raw bytes last verified equal to the loaded policy.
        # None until the first successful full check (fail safe).
        self._ok_bytes_hash: str | None = None

    def unchanged(self) -> bool:
        try:
            data = Path(self._lp.path).read_bytes()  # single read: hash and parse this buffer
            bh = sha256_bytes(data)
            if bh == self._ok_bytes_hash:
                return True  # identical bytes -> identical policy
            _, h = _parse_bytes(data, self._lp.path)
            if h == self._lp.policy_hash:
                self._ok_bytes_hash = bh
                return True
            return False
        except Exception:
            return False
