from datetime import datetime, timezone

import pytest

from shield.core.canonical import canonical_json, sha256_hex
from shield.core.stop_reasons import StopReason


def test_key_order_irrelevant():
    assert sha256_hex({"b": 1, "a": "é"}) == sha256_hex({"a": "é", "b": 1})


def test_exact_bytes():
    assert canonical_json({"b": [1, 2], "a": "é"}) == '{"a":"é","b":[1,2]}'.encode("utf-8")


def test_nan_rejected():
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def test_datetime_utc_z():
    assert canonical_json({"t": datetime(2026, 11, 30, tzinfo=timezone.utc)}) == b'{"t":"2026-11-30T00:00:00Z"}'


def test_stop_reasons_exact_set():
    assert {s.value for s in StopReason} == {"COMPLETED","BUDGET_EXHAUSTED","TIMEOUT","DENIED","TOOL_FAILURE","MALFORMED_OUTPUT","UNTRUSTED_TARGET","EVIDENCE_UNVERIFIED","THRESHOLD_NOT_MET","INSUFFICIENT_INDEPENDENT_SOURCES","UNRESOLVED_CONFLICT","MISSED_ACTION","DUPLICATE_ACTION","IDEMPOTENCY_CONFLICT","APPROVAL_MISMATCH","APPROVAL_EXPIRED","APPROVAL_REJECTED","POLICY_TAMPERED","CANARY_TOUCHED","ESCALATED"}
