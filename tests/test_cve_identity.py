"""vendor, product, fixed_versions and origin describe ONE product.

Several feeds write the same CVE row. NVD describes CVE-2026-66799 by CPE
product; MSRC describes it by Windows SKU and ships the build that fixes it.
Both are true and they are not about the same thing.

The upsert used to protect vendor and product from being overwritten - correct
while NVD was the only feed describing Microsoft - and let everything else
through. Wiring MSRC put a second authoritative writer on those rows and split
them: the CVE ended up holding NVD's product "windows 10 1607" against MSRC's
fixed build for Server 2019, 10.0.17763.9121, with `origin` claiming MSRC for a
product MSRC never named.

Nothing in that row is false on its own. Together it says a 1607 host is fixed
at a build belonging to a different Windows release - which is how a machine
gets called patched when it is not.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.db import Base
from app.jobs.collect import _upsert_cve_from_extra
from app.models import Cve

NOW = datetime(2026, 9, 10)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


def raw(origin, vendor, product, fixed, cve="CVE-2026-66799", url=None):
    return RawItem(
        external_id=cve, title=f"{product} flaw", summary="d", url=url,
        published_at=NOW, cve_id=cve,
        extra={"vendor": vendor, "product": product,
               "fixed_versions": fixed, "origin": origin},
    )


def store(s, item):
    _upsert_cve_from_extra(s, item, "vendor_advisory")
    s.flush()


def row(s, cve="CVE-2026-66799") -> Cve:
    return s.get(Cve, cve)


# ---------------------------------------------------------- the regression

def test_a_later_feed_cannot_pair_its_build_with_another_feeds_product(session):
    """The exact split that happened."""
    store(session, raw("nvd", "microsoft", "windows 10 1607", ["10.0.14393.8868"]))
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"]))

    r = row(session)
    assert r.product == "windows 10 1607"
    assert r.fixed_versions == ["10.0.14393.8868"], (
        "the build must belong to the product stored beside it")
    assert r.origin == "nvd", "origin must name the feed the identity came from"


def test_the_whole_identity_moves_or_none_of_it_does(session):
    store(session, raw("nvd", "microsoft", "windows 10 1607", ["10.0.14393.8868"]))
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"]))
    r = row(session)
    assert (r.vendor, r.product, r.fixed_versions, r.origin) == (
        "microsoft", "windows 10 1607", ["10.0.14393.8868"], "nvd")


def test_a_refiled_cve_does_not_keep_the_last_products_fix(session):
    """CVE-2026-96951: MSRC filed it under Server 2016 with its
    build, then NVD re-filed it under "outlook web" with no fix of its own.
    The empty value was skipped, so Outlook sat beside a Windows build."""
    store(session, raw("msrc", "Microsoft", "Windows Server 2016", ["10.0.14393.9612"],
                       cve="CVE-2026-96951"))
    store(session, raw("nvd", "microsoft", "outlook web", [], cve="CVE-2026-96951"))
    r = row(session, "CVE-2026-96951")
    assert (r.product, r.origin) == ("outlook web", "nvd")
    assert not r.fixed_versions, "the Server 2016 build belongs to Server 2016"


def test_the_same_product_redescribed_without_a_fix_keeps_it(session):
    store(session, raw("msrc", "Microsoft", "Windows Server 2016", ["10.0.14393.9612"]))
    store(session, raw("nvd", "microsoft", "windows server 2016", []))
    assert row(session).fixed_versions == ["10.0.14393.9612"]


# ------------------------------------------------- what must still get in

def test_a_feed_may_still_create_a_cve_nvd_has_not_seen(session):
    """660 of MSRC's CVEs were ids the board did not hold. Guarding the row
    must not mean refusing the row."""
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"]))
    r = row(session)
    assert r.origin == "msrc"
    assert r.product == "Windows Server 2019"
    assert r.fixed_versions == ["10.0.17763.9121"]


def test_nvd_arriving_later_may_still_enrich_its_own_row(session):
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"]))
    store(session, raw("nvd", "microsoft", "windows server 2019", ["10.0.17763.9121"]))
    assert row(session).origin == "nvd"


def test_a_second_msrc_run_updates_its_own_row(session):
    """Idempotence: the same feed re-describing its own CVE is not a conflict."""
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9000"]))
    store(session, raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"]))
    assert row(session).fixed_versions == ["10.0.17763.9121"]


def test_fields_outside_the_identity_are_still_accepted(session):
    """A later feed's CVSS or description is not a claim about which product
    the row describes, so the guard must not swallow it."""
    store(session, raw("nvd", "microsoft", "windows 10 1607", ["10.0.14393.8868"]))
    later = raw("msrc", "Microsoft", "Windows Server 2019", ["10.0.17763.9121"])
    later.extra["cvss_score"] = 9.8
    store(session, later)
    r = row(session)
    assert r.cvss_score == 9.8
    assert r.product == "windows 10 1607"


def test_a_row_with_no_product_yet_takes_the_first_one_offered(session):
    """The guard keys on an EXISTING product. An empty row is not a conflict."""
    bare = RawItem(external_id="CVE-2026-1", title="t", summary="s",
                   published_at=NOW, cve_id="CVE-2026-1",
                   extra={"origin": "nvd", "cvss_score": 5.0})
    store(session, bare)
    store(session, raw("msrc", "Microsoft", "Windows Server 2022",
                       ["10.0.20348.5499"], cve="CVE-2026-1"))
    r = row(session, "CVE-2026-1")
    assert r.product == "Windows Server 2022"
    assert r.fixed_versions == ["10.0.20348.5499"]
