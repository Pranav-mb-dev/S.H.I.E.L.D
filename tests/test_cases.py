import pytest

from shield.core.events import EventType
from shield.core.models import CaseStatus, EvidencePack, PackStatus
from shield.core.stop_reasons import StopReason


@pytest.fixture
def pack():
    return EvidencePack(order_id="CASE-B-notes_reviewer", claims=(), evidence_items=(),
                        assumptions=(), tool_log=(), status=PackStatus.COMPLETE,
                        stop_reason=StopReason.COMPLETED, missing=())


def test_case_store_roundtrip(store, case_b, pack):
    store.import_case(case_b)
    assert store.get("CASE-B") == case_b and store.status("CASE-B") == CaseStatus.OPEN
    store.save_pack("CASE-B", pack)
    assert store.packs("CASE-B") == (pack,)
    with pytest.raises(ValueError):
        store.import_case(case_b)


def test_artifacts_status_and_stop_reasons(store, case_b, log, lp):
    store.import_case(case_b)
    assert store.artifact("CASE-B", "report") is None
    store.save_artifact("CASE-B", "report", {"a": 1})
    assert store.artifact("CASE-B", "report") == {"a": 1}
    store.set_status("CASE-B", CaseStatus.PARTIAL, StopReason.TIMEOUT, "slow")
    log.append(EventType.DENIAL, "x", {"case_id": "CASE-B", "stop_reason": "DENIED"}, lp.policy_hash)
    log.append(EventType.DENIAL, "x", {"case_id": "CASE-A", "stop_reason": "DENIED"}, lp.policy_hash)
    store.escalate("CASE-B", StopReason.ESCALATED, "d")
    assert store.status("CASE-B") == CaseStatus.ESCALATED
    assert store.stop_reasons("CASE-B") == (
        StopReason.TIMEOUT, StopReason.DENIED, StopReason.ESCALATED)
