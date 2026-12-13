"""
Patch-Tuesday date math: rapid7_console._patch_tuesday / _pt_cycles, checked
against an independently-computed expected date (NOT the module's own
"days_until_tuesday" arithmetic), plus a parity check against trends.py's
separate implementation of the same "2nd Tuesday of the month" business rule
-- both files encode it independently and must never drift apart.
"""
import calendar
import datetime as dt

import pytest

import rapid7_console
import trends


def _expected_second_tuesday(year, month):
    """Independent reference implementation: brute-force every day in the
    month via calendar.monthrange and pick the 2nd Tuesday, rather than
    replicating the module's own offset arithmetic."""
    days_in_month = calendar.monthrange(year, month)[1]
    tuesdays = [d for d in range(1, days_in_month + 1)
                if dt.date(year, month, d).weekday() == 1]  # Monday=0 -> Tuesday=1
    return dt.date(year, month, tuesdays[1])


# (year, month) pairs spanning several years, including a leap-year February
# (2024-02) and a non-leap February (2025-02), and a December/January pair.
KNOWN_DATES = [
    (2022, 1), (2022, 6), (2022, 12),
    (2023, 2), (2023, 3), (2023, 11),
    (2024, 1), (2024, 2), (2024, 12),
    (2025, 2), (2025, 7), (2025, 12),
    (2026, 1), (2026, 2), (2026, 7),
]


@pytest.mark.parametrize("year,month", KNOWN_DATES)
def test_patch_tuesday_matches_independent_calculation(year, month):
    assert rapid7_console._patch_tuesday(year, month) == _expected_second_tuesday(year, month)


def _iter_months(start_year, start_month, n):
    y, m = start_year, start_month
    for _ in range(n):
        yield y, m
        m += 1
        if m == 13:
            y, m = y + 1, 1


@pytest.mark.parametrize("year,month", list(_iter_months(2022, 1, 36)))
def test_patch_tuesday_parity_with_trends_over_36_months(year, month):
    """rapid7_console.py and trends.py each define their own _patch_tuesday
    (different callers, different files) -- they must agree on every month."""
    assert rapid7_console._patch_tuesday(year, month) == trends._patch_tuesday(year, month)


# ---------------------------------------------------------------------------
# _pt_cycles -- depends on "today", so we freeze rapid7_console's notion of
# now. datetime.datetime is a C type whose .now() can't be monkeypatched
# directly, but it CAN be subclassed, and rapid7_console imported the class
# itself (`from datetime import datetime`) -- so replacing that one name in
# the module's namespace is enough.
# ---------------------------------------------------------------------------
class _FrozenDatetime(dt.datetime):
    _fixed_now = None

    @classmethod
    def now(cls, tz=None):
        return cls._fixed_now


def _freeze(monkeypatch, moment):
    frozen = type("_Frozen", (_FrozenDatetime,), {"_fixed_now": moment})
    monkeypatch.setattr(rapid7_console, "datetime", frozen)


def _utc(d, hour=0):
    return dt.datetime(d.year, d.month, d.day, hour, tzinfo=dt.timezone.utc)


def test_pt_cycles_before_this_months_patch_tuesday_uses_previous_month(monkeypatch):
    pt_july_2026 = _expected_second_tuesday(2026, 7)
    _freeze(monkeypatch, _utc(pt_july_2026) - dt.timedelta(days=1))  # day before PT

    cycles = rapid7_console._pt_cycles(6)

    assert len(cycles) == 6
    assert cycles[0] == _expected_second_tuesday(2026, 6)  # this month not yet due -> last month
    assert cycles == sorted(cycles, reverse=True)  # newest first


def test_pt_cycles_after_this_months_patch_tuesday_uses_this_month(monkeypatch):
    pt_july_2026 = _expected_second_tuesday(2026, 7)
    _freeze(monkeypatch, _utc(pt_july_2026, hour=9) + dt.timedelta(days=1))  # day after PT

    cycles = rapid7_console._pt_cycles(6)

    assert cycles[0] == pt_july_2026


def test_pt_cycles_month_boundary_rolls_back_across_the_year(monkeypatch):
    # Jan 1st is always before that January's 2nd Tuesday (earliest possible is
    # the 8th), so the newest cycle must roll back across the year boundary.
    _freeze(monkeypatch, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))

    cycles = rapid7_console._pt_cycles(3)

    assert cycles == [
        _expected_second_tuesday(2025, 12),
        _expected_second_tuesday(2025, 11),
        _expected_second_tuesday(2025, 10),
    ]
