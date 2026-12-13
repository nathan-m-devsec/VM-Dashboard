"""Every CVE Rapid7 reports on our hosts reaches the board: a
lane judges the advisory, Rapid7 the machine. 1,620 CVEs were dropped while
Rapid7 reported them on 25,932 host/CVE pairs."""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.models import Cve


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_a_cve_rapid7_reports_is_tracked_whatever_the_lanes_said(session):
    from app.jobs.resolve import tracked_cves

    session.add_all([Cve(cve_id="CVE-2026-69651", vendor="microsoft", product=".net framework"),
                     Cve(cve_id="CVE-2026-1", vendor="x", product="y")])
    session.flush()
    reports = ScannerReports({("h1", "CVE-2026-69651"): {"microsoft-dot_net_framework"},
                              ("h2", "CVE-2026-2"): set()}, None)
    assert [c.cve_id for c in tracked_cves(session, reports)] == ["CVE-2026-69651"]
    assert tracked_cves(session) == []


def test_rapid7_cves_with_no_record_are_fetched_most_hosts_first(session, monkeypatch):
    from app.jobs.collect import _rapid7_cves_without_a_record

    session.add(Cve(cve_id="CVE-2026-3", vendor="x", product="y"))
    session.flush()
    pairs = {(f"h{i}", "CVE-2019-1") for i in range(3)} | {(f"h{i}", "CVE-2020-2") for i in range(12)} \
        | {(f"h{i}", "CVE-2026-3") for i in range(40)}
    reports = ScannerReports({p: {"some-check"} for p in pairs}, None)
    monkeypatch.setattr("app.core.scanner_reports.load", lambda s: reports)
    # CVE-2026-3 has a record; of the others, the one on 12 hosts first.
    assert _rapid7_cves_without_a_record(session) == ["CVE-2020-2", "CVE-2019-1"]


def test_no_rapid7_data_fetches_nothing(session, monkeypatch):
    from app.jobs.collect import _rapid7_cves_without_a_record

    monkeypatch.setattr("app.core.scanner_reports.load", lambda s: None)
    assert _rapid7_cves_without_a_record(session) == []


def test_more_cves_than_sqlite_takes_in_one_statement_are_all_read(session, monkeypatch):
    from app.jobs import resolve

    monkeypatch.setattr(resolve, "_IN_CHUNK", 3)
    session.add_all([Cve(cve_id=f"CVE-2026-{i}", vendor="x", product="y") for i in range(10)])
    session.flush()
    reports = ScannerReports({("h1", f"CVE-2026-{i}"): {"x"} for i in range(10)}, None)
    assert len(resolve.tracked_cves(session, reports)) == 10


FREAK = {"id": "CVE-2015-0204", "descriptions": [{"lang": "en", "value": "OpenSSL RSA downgrade"}],
         "configurations": [{"nodes": [{"cpeMatch": [{
             "vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "1.0.1k"}]}]}]}


def test_a_record_asked_for_by_id_is_kept_where_the_inventory_spells_it_otherwise():
    from app.collectors.nvd import EstateIndex, NvdCollector, NvdKevRecords, NvdRapid7Records

    assert NvdCollector(estate=EstateIndex())._to_item(FREAK) is None
    for kind in (NvdKevRecords, NvdRapid7Records):
        item = kind(estate=EstateIndex())._to_item(FREAK)
        assert (item.extra["vendor"], item.extra["product"]) == ("openssl", "openssl")
        assert item.extra["fixed_versions"] == ["1.0.1k"]
        assert item.extra["estate_relevance"] == "listed"


def test_a_record_asked_for_by_id_with_no_products_yet_is_kept_with_none():
    from app.collectors.nvd import EstateIndex, NvdCollector, NvdKevRecords

    unanalysed = {"id": "CVE-2024-6409", "descriptions": [{"lang": "en", "value": "OpenSSH race"}]}
    assert NvdCollector(estate=EstateIndex())._to_item(unanalysed) is None
    item = NvdKevRecords(estate=EstateIndex())._to_item(unanalysed)
    assert (item.cve_id, item.extra["vendor"], item.extra["product"]) == ("CVE-2024-6409", "", "")
