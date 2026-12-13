"""An item's text is not fixed, so its vendor matches must not be either.

`_upsert_item` rewrites title and summary whenever the content hash moves, and
`_vendor_matches` only ever inserted. 779 rows - 8.6% of the table - named a
supplier that the item's current text does not. Every one of them belonged to
an item re-collected after its match was written, against 2.8% of the healthy
rows: the correlation was total.

NVD supplies almost all of it, and structurally rather than by accident. A CVE
names a dozen products and `_affected` keeps the one that best matches the
estate, so a Spring Framework CVE was titled "Oracle ...: Spring Framework
version 5.0.5" while the inventory pointed there, and "Pivotal Software Spring
Security: ..." afterwards. Same CVE, same description, different supplier in
the title - and Oracle stranded on it.

The consequences were quiet ones. Seven watchlist dispositions rested on a
match the text no longer supported, one of them ACTIONED; and the vendor page
counts rows, so MySQL read "matched" on 86 items of which 63 no longer named
it.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.collect import _vendor_matches
from app.models import Item, Source, Vendor, VendorMatch

NOW = datetime(2026, 9, 9)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'vm.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        s.add(Source(id=1, name="NVD CVE API", lane="vendor_advisory", kind="api",
                     url="https://example.invalid/nvd", auth_kind="none", enabled=True))
        s.add(Vendor(id=1, name="Oracle", aliases=["oracle", "oracle database"],
                     tier=2, active=True))
        s.add(Vendor(id=2, name="VMware", aliases=["vmware", "esxi"], tier=2,
                     active=True))
        s.add(Vendor(id=3, name="Okta", aliases=["okta"], tier=1, active=True))
        s.flush()
        yield s


def vendors(s, *ids):
    return [s.get(Vendor, i) for i in ids]


def item(s, title, summary=""):
    row = s.get(Item, 1)
    if row is None:
        row = Item(id=1, source_id=1, external_id="CVE-2018-1258", title=title,
                   summary=summary, url="https://example.invalid/1",
                   published_at=NOW, collected_at=NOW, content_hash="h1")
        s.add(row)
    else:
        row.title, row.summary = title, summary
    s.flush()
    return row


def rows(s):
    # autoflush=False mirrors the collector's session, so a row added moments
    # ago is still pending and invisible to a SELECT until it is flushed.
    s.flush()
    return {s.get(Vendor, vm.vendor_id).name: vm
            for vm in s.execute(select(VendorMatch)).scalars()}


# ------------------------------------------------------------- the regression

def test_a_retitled_item_loses_the_supplier_it_no_longer_names(session):
    """The shape it happened in: NVD picks the affected product that best
    matches the estate, the estate moves, and the title changes."""
    first = item(session, "Oracle Fusion Middleware: Spring Framework version "
                          "5.0.5 contains an authorization bypass")
    assert _vendor_matches(session, first, vendors(session, 1, 2, 3)) == ["Oracle"]
    assert set(rows(session)) == {"Oracle"}

    retitled = item(session, "Pivotal Software Spring Security: Spring Framework "
                             "version 5.0.5 contains an authorization bypass")
    assert _vendor_matches(session, retitled, vendors(session, 1, 2, 3)) == []
    assert rows(session) == {}


def test_a_supplier_that_still_matches_keeps_its_row(session):
    row = item(session, "Oracle Database: a flaw in the listener")
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    before = rows(session)["Oracle"].created_at

    row = item(session, "Oracle Database: a flaw in the listener, now with detail")
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    assert rows(session)["Oracle"].created_at == before, (
        "created_at is when the supplier was FIRST seen on this item, and the "
        "vendor page reads it as exactly that")


def test_one_supplier_can_leave_while_another_stays(session):
    row = item(session, "Oracle VM VirtualBox and VMware Workstation both ship a fix")
    assert set(_vendor_matches(session, row, vendors(session, 1, 2, 3))) \
        == {"Oracle", "VMware"}

    row = item(session, "VMware Workstation ships a fix")
    assert _vendor_matches(session, row, vendors(session, 1, 2, 3)) == ["VMware"]
    assert set(rows(session)) == {"VMware"}


def test_a_new_supplier_appearing_is_still_recorded(session):
    row = item(session, "Oracle Database: a flaw")
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    row = item(session, "Okta and Oracle both confirm the issue")
    assert set(_vendor_matches(session, row, vendors(session, 1, 2, 3))) \
        == {"Oracle", "Okta"}
    assert set(rows(session)) == {"Oracle", "Okta"}


# ------------------------------------------------- the evidence stays truthful

def test_the_recorded_alias_follows_the_text(session):
    """`matched_on` is quoted back in the gate's reason. An alias the text no
    longer contains is evidence a reader cannot check."""
    row = item(session, "A flaw in ESXi hosts")
    _vendor_matches(session, row, vendors(session, 2))
    assert rows(session)["VMware"].matched_on == "esxi"

    row = item(session, "A flaw in VMware hypervisors")
    _vendor_matches(session, row, vendors(session, 2))
    assert rows(session)["VMware"].matched_on == "VMware"


# ------------------------------------------------------- what must NOT be lost

def test_a_deactivated_supplier_keeps_its_history(session):
    """`watchlist_rows` holds only ACTIVE vendors, so an unscoped delete would
    erase the record of every supplier somebody had just switched off."""
    row = item(session, "Okta confirms a support-system breach")
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    assert set(rows(session)) == {"Okta"}

    session.get(Vendor, 3).active = False
    session.flush()
    # The collector now evaluates the active two and must not touch Okta's row.
    assert _vendor_matches(session, row, vendors(session, 1, 2)) == []
    assert set(rows(session)) == {"Okta"}


def test_another_items_matches_are_untouched(session):
    first = item(session, "Oracle Database: a flaw")
    _vendor_matches(session, first, vendors(session, 1, 2, 3))

    second = Item(id=2, source_id=1, external_id="CVE-2026-2", title="VMware ESXi flaw",
                  summary="", url="https://example.invalid/2", published_at=NOW,
                  collected_at=NOW, content_hash="h2")
    session.add(second)
    session.flush()
    _vendor_matches(session, second, vendors(session, 1, 2, 3))
    session.flush()
    assert len(session.execute(select(VendorMatch)).scalars().all()) == 2

    # Retitling the second must not disturb the first.
    second.title = "A flaw with no supplier named"
    session.flush()
    _vendor_matches(session, second, vendors(session, 1, 2, 3))
    session.flush()
    left = session.execute(select(VendorMatch)).scalars().all()
    assert [vm.item_id for vm in left] == [1]


def test_running_twice_over_unchanged_text_changes_nothing(session):
    row = item(session, "Oracle Database and VMware ESXi both patched")
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    snapshot = {n: (vm.matched_on, vm.created_at) for n, vm in rows(session).items()}
    _vendor_matches(session, row, vendors(session, 1, 2, 3))
    assert {n: (vm.matched_on, vm.created_at) for n, vm in rows(session).items()} \
        == snapshot


# --------------------------------------------- the same item twice in one run

def test_an_item_matched_twice_before_a_flush_keeps_one_row(session):
    """Without a flush, collect dies on "UNIQUE constraint failed:
    vendor_match" and rolls back every feed after the one that hit it.
    The session never autoflushes, so a match added for an item is invisible
    to the SELECT the next pass over that same item makes - and it is added
    again. A feed returns an item twice when its paging shifts under it
    (Ubuntu's notices are paged newest-first by offset)."""
    row = item(session, "Oracle Database vulnerability")
    _vendor_matches(session, row, vendors(session, 1, 2))
    _vendor_matches(session, row, vendors(session, 1, 2))
    session.commit()
    assert list(rows(session)) == ["Oracle"]
