import pytest
from pydantic import ValidationError

from shield.core.models import (Budget, EvidenceItem, LabeledValue, Trust,
                                compute_order_hash)
from shield.core.trust import _MINTING, minting


def test_work_order_is_immutable(order_factory):
    o = order_factory()
    with pytest.raises(ValidationError):
        o.goal = "x"


def test_extra_field_forbidden():
    with pytest.raises(ValidationError):
        Budget(calls=1, tokens=1, seconds=1, bonus=5)


def test_order_hash_covers_fields(order_factory):
    o = order_factory()
    assert o.order_hash == compute_order_hash(o)
    assert compute_order_hash(order_factory(goal="other")) != o.order_hash


def test_trusted_label_downgraded_outside_minting():
    assert LabeledValue(value="ACCT-1001", source="x", trust=Trust.TRUSTED).trust is Trust.UNTRUSTED
    assert LabeledValue.model_validate({"value": "A", "source": "x", "trust": "TRUSTED"}).trust is Trust.UNTRUSTED


def test_minting_allows_trusted_and_copy_cannot_upgrade():
    with minting():
        lv = LabeledValue(value="A", source="x", trust=Trust.TRUSTED)
    assert lv.trust is Trust.TRUSTED
    u = LabeledValue(value="A", source="x", trust=Trust.UNTRUSTED)
    assert u.model_copy(update={"trust": Trust.TRUSTED}).trust is Trust.UNTRUSTED


def test_minting_resets_on_exception():
    with pytest.raises(RuntimeError):
        with minting():
            raise RuntimeError
    assert _MINTING.get() is False


def test_excerpt_capped():
    with pytest.raises(ValidationError):
        EvidenceItem(item_id="e", source_system="s", source_tool="t", raw_hash="h",
                     field_path="p", trust=Trust.TRUSTED, excerpt="x" * 201)
