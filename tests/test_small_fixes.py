"""Three small defects found by the sanity sweep.

None of them changes a verdict. They are the kind of thing that makes a board
look untended, or quietly inflates a count nobody re-derives.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from app.jobs.collect import _readable
from app.jobs.inventory import _drop_duplicate_rows


# ------------------------------------------------- escaped text on the board

@pytest.mark.parametrize("raw,expected", [
    ("Agentimus &amp; llms.txt", "Agentimus & llms.txt"),
    ("Windows &quot;God Mode&quot;", 'Windows "God Mode"'),
    ("a &lt;script&gt; tag", "a <script> tag"),
    ("caf&#233;", "café"),
    ("nothing to undo", "nothing to undo"),
])
def test_feed_escaping_is_undone(raw, expected):
    """Feeds escape for HTML; we render with textContent, so the entity showed."""
    assert _readable(raw) == expected


def test_it_unescapes_exactly_once():
    """"&amp;amp;" is how a feed correctly escapes the literal text "&amp;".
    Unescaping twice would turn it into "&", and "&amp;lt;" into a real "<" -
    inventing markup in a title is worse than leaving an entity in it."""
    assert _readable("A &amp;amp; B") == "A &amp; B"
    assert _readable("&amp;lt;b&amp;gt;") == "&lt;b&gt;"


@pytest.mark.parametrize("value", [None, ""])
def test_empty_text_survives(value):
    assert _readable(value) == ""


# ------------------------------------------- duplicate console asset records

def row(host, product, version, scanned, asset_id, vendor="Microsoft"):
    return {"hostname": host, "vendor": vendor, "product": product,
            "version": version, "last_scanned_at": scanned,
            "console_asset_id": asset_id}


def test_one_row_survives_per_host_product_version():
    """The console holds 26 records for one machine; merging them by hostname
    multiplied its software list by 26."""
    rows = [row("h", "7-Zip", "26.02", datetime(2026, 9, n + 1), n) for n in range(26)]
    kept, dropped = _drop_duplicate_rows(rows)
    assert len(kept) == 1 and dropped == 25


def test_the_freshest_record_wins():
    """So the surviving row carries the current scan date, not an arbitrary one."""
    rows = [
        row("h", "7-Zip", "26.02", datetime(2026, 9, 1), 1),
        row("h", "7-Zip", "26.02", datetime(2026, 9, 7), 2),
        row("h", "7-Zip", "26.02", datetime(2026, 8, 1), 3),
    ]
    kept, _ = _drop_duplicate_rows(rows)
    assert kept[0]["console_asset_id"] == 2


def test_two_versions_of_one_product_are_two_rows():
    """The thing this must never do: a host genuinely running two builds keeps
    both, or the estate stops being able to say it is vulnerable on one."""
    rows = [
        row("h", "Log4j", "1.2.13", datetime(2026, 9, 1), 1),
        row("h", "Log4j", "2.17.1", datetime(2026, 9, 1), 1),
    ]
    kept, dropped = _drop_duplicate_rows(rows)
    assert len(kept) == 2 and dropped == 0


def test_the_same_product_on_two_hosts_is_two_rows():
    rows = [
        row("a", "7-Zip", "26.02", datetime(2026, 9, 1), 1),
        row("b", "7-Zip", "26.02", datetime(2026, 9, 1), 2),
    ]
    kept, dropped = _drop_duplicate_rows(rows)
    assert len(kept) == 2 and dropped == 0


def test_a_missing_scan_date_never_beats_a_real_one():
    rows = [
        row("h", "7-Zip", "26.02", None, 9),
        row("h", "7-Zip", "26.02", datetime(2026, 9, 1), 1),
    ]
    kept, _ = _drop_duplicate_rows(rows)
    assert kept[0]["console_asset_id"] == 1


def test_the_result_does_not_depend_on_input_order():
    """A run-to-run reshuffle looks like the estate moved."""
    rows = [
        row("h", "7-Zip", "26.02", datetime(2026, 9, 1), 1),
        row("h", "7-Zip", "26.02", datetime(2026, 9, 1), 7),
    ]
    a, _ = _drop_duplicate_rows(rows)
    b, _ = _drop_duplicate_rows(list(reversed(rows)))
    assert a[0]["console_asset_id"] == b[0]["console_asset_id"] == 7


def test_versionless_rows_are_still_deduplicated():
    """2,831 rows carry no version at all - mostly Microsoft components."""
    rows = [row("h", "MSXML", None, datetime(2026, 9, 1), n) for n in range(4)]
    kept, dropped = _drop_duplicate_rows(rows)
    assert len(kept) == 1 and dropped == 3
