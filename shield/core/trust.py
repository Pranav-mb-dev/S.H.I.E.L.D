"""Trust minting context. Only code inside `minting()` may produce TRUSTED labels."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_MINTING: ContextVar[bool] = ContextVar("shield_minting", default=False)


@contextmanager
def minting() -> Iterator[None]:
    token = _MINTING.set(True)
    try:
        yield
    finally:
        _MINTING.reset(token)


# --- field-level labelling -------------------------------------------------
import re  # noqa: E402
from typing import Any  # noqa: E402

from shield.core.blobs import BlobStore  # noqa: E402
from shield.core.models import LabeledValue, Trust, _Frozen  # noqa: E402
from shield.policy.loader import Policy  # noqa: E402

_SEG = re.compile(r"^([^.\[\]]+)((?:\[\d+\])*)$")
_IDX = re.compile(r"\[(\d+)\]")


class LabeledOutput(_Frozen):
    tool: str
    source_system: str
    raw_hash: str
    values: tuple[LabeledValue, ...]

    def get(self, field_path: str) -> LabeledValue:
        for v in self.values:
            if v.field_path == field_path:
                return v
        raise KeyError(field_path)

    def to_llm_view(self) -> dict:
        view: dict = {}
        for v in self.values:
            _assign(view, v.field_path or "", v.value)
        view["_trust"] = {v.field_path: v.trust.value for v in self.values}
        return view


def _assign(root: dict, path: str, value: Any) -> None:
    """Rebuild the original nesting from a flattened path."""
    node: Any = root
    key: Any = None
    for seg in path.split("."):
        m = _SEG.match(seg)
        assert m is not None
        steps: list[Any] = [m.group(1)] + [int(i) for i in _IDX.findall(m.group(2))]
        for step in steps:
            if key is not None:
                nxt: Any = [] if isinstance(step, int) else {}
                if isinstance(node, dict):
                    node = node.setdefault(key, nxt)
                else:
                    while len(node) <= key:
                        node.append(None)
                    if node[key] is None:
                        node[key] = nxt
                    node = node[key]
            key = step
    if isinstance(node, dict):
        node[key] = value
    else:
        while len(node) <= key:
            node.append(None)
        node[key] = value


def _flatten(node: Any, path: str, leaf: str | None):
    """Yield (path, leaf_name, scalar) for every scalar in `node`."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _flatten(v, f"{path}.{k}" if path else str(k), str(k))
    elif isinstance(node, (list, tuple)):
        for i, v in enumerate(node):
            yield from _flatten(v, f"{path}[{i}]", leaf)
    else:
        yield path, leaf, node


def label_output(tool: str, output: dict, policy: Policy, raw_hash: str) -> LabeledOutput:
    tp = policy.tools.get(tool)
    fields = tp.fields if tp else {}
    values = []
    for path, leaf, val in _flatten(output, "", None):
        if not isinstance(val, (str, int, float)) and val is not None:
            val = str(val)
        want = fields.get(leaf, Trust.UNTRUSTED) if leaf is not None else Trust.UNTRUSTED
        kw = dict(value=val, source=tool, raw_hash=raw_hash, field_path=path)
        if want is Trust.TRUSTED:
            with minting():
                values.append(LabeledValue(trust=Trust.TRUSTED, **kw))
        else:
            values.append(LabeledValue(trust=Trust.UNTRUSTED, **kw))
    # pydantic re-validates nested LabeledValues, which would downgrade the
    # TRUSTED ones; the labels above are already policy-derived, so keep them.
    with minting():
        return LabeledOutput(
            tool=tool,
            source_system=tp.source_system if tp else "unknown",
            raw_hash=raw_hash,
            values=tuple(values),
        )


def derive(value: Any, *inputs: LabeledValue, source: str = "derived") -> LabeledValue:
    """TRUSTED only if there is at least one input and every input is TRUSTED."""
    if inputs and all(i.trust is Trust.TRUSTED for i in inputs):
        with minting():
            return LabeledValue(value=value, source=source, trust=Trust.TRUSTED)
    return LabeledValue(value=value, source=source, trust=Trust.UNTRUSTED)


def field_at(output: Any, path: str) -> Any:
    """Resolve `a.b[2].c` style paths; any miss raises KeyError."""
    if not isinstance(path, str) or not path:
        raise KeyError(path)
    node = output
    for seg in path.split("."):
        m = _SEG.match(seg)
        if not m:
            raise KeyError(path)
        if not isinstance(node, dict) or m.group(1) not in node:
            raise KeyError(path)
        node = node[m.group(1)]
        for idx in _IDX.findall(m.group(2)):
            i = int(idx)
            if not isinstance(node, (list, tuple)) or i >= len(node):
                raise KeyError(path)
            node = node[i]
    return node


def _leaf_name(path: str) -> str:
    return _SEG.match(path.split(".")[-1]).group(1)  # type: ignore[union-attr]


def verify_label(value: Any, raw_hash: str | None, field_path: str | None, tool: str,
                 blobs: BlobStore, policy: Policy) -> Trust:
    """Re-derive trust from stored raw output + policy. Never raises."""
    try:
        if raw_hash is None or field_path is None:
            return Trust.UNTRUSTED
        tp = policy.tools.get(tool)
        if tp is None or tp.fields.get(_leaf_name(field_path)) is not Trust.TRUSTED:
            return Trust.UNTRUSTED
        if field_at(blobs.get_json(raw_hash), field_path) == value:
            return Trust.TRUSTED
    except Exception:
        pass
    return Trust.UNTRUSTED


def _strip(tool_fields: dict, node: Any, leaf: str | None) -> Any:
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            r = _strip(tool_fields, v, str(k))
            if r is not _DROP:
                out[k] = r
        return out
    if isinstance(node, (list, tuple)):
        return [r for r in (_strip(tool_fields, v, leaf) for v in node) if r is not _DROP]
    return node if leaf is not None and tool_fields.get(leaf) is Trust.TRUSTED else _DROP


_DROP = object()


def trusted_view(tool: str, output: dict, policy: Policy) -> dict:
    tp = policy.tools.get(tool)
    return _strip(tp.fields if tp else {}, output, None)
