from datetime import datetime, timezone

from shield.core.clock import FixedClock, RecordingSleep


def test_recording_sleep_advances_fixed_clock():
    c = FixedClock(datetime(2026, 11, 30, tzinfo=timezone.utc))
    s = RecordingSleep(c)
    s(2)
    assert c.now() == datetime(2026, 11, 30, 0, 0, 2, tzinfo=timezone.utc) and s.calls == [2]
