"""Canonical JSON and hashing. Every hash in S.H.I.E.L.D goes through here."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel


def _iso_z(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("naive datetime not allowed in canonical JSON")
    s = dt.astimezone(timezone.utc).isoformat()
    return s[:-6] + "Z" if s.endswith("+00:00") else s


def _default(o: Any) -> Any:
    if isinstance(o, BaseModel):
        return o.model_dump(mode="json")
    if isinstance(o, datetime):
        return _iso_z(o)
    raise TypeError(f"not canonically serialisable: {type(o).__name__}")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_default,
    ).encode("utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_hex(obj: Any) -> str:
    return sha256_bytes(canonical_json(obj))
