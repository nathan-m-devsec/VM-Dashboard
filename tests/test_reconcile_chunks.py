"""Reconcile: too many SQL variables.

Asking for the CVE records of every finding in one IN (...), one bound
parameter per finding, duplicates included, fails with "(sqlite3.OperationalError)
too many SQL variables" once the findings on Rapid7's CVEs pass SQLite's
32,766. Both lookups go in chunks of distinct ids; the result must not change.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs import reconcile
from app.models import Asset, Confidence, Cve, ExternalVerdict, Finding

SOURCE = "rapid7-console-uk"
CVES = [f"CVE-2026-{1000 + i}" for i in range(7)]


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for host, plane in (("web1", "product"), ("desk1", "corporate")):
            s.add(Asset(hostname=host, site="Demo Internal - Gateway", plane=plane, vendor="Apache",
                        product="Tomcat", version="9.0.50", source_system=SOURCE,
                        last_scanned_at=datetime(2026, 9, 1), agent_present=True,
                        credentialed_scan=True, assessed_for_vulns=True))
        for n, cve_id in enumerate(CVES):
            s.add(Cve(cve_id=cve_id, vendor="apache", product="tomcat", fixed_versions=["9.0.99"],
                      cvss_score=9.8, affected_ranges=[{"vendor": "apache", "product": "tomcat",
                                                        "end_excluding": "9.0.99"}]))
            # a finding per plane: the old lookup sent each CVE twice
            for plane in ("product", "corporate"):
                s.add(Finding(cve_id=cve_id, plane=plane, confidence=Confidence.VULNERABLE.value,
                              score=float(50 + n)))
            for host in ("web1", "desk1"):
                s.add(ExternalVerdict(source=SOURCE, hostname=host, cve_id=cve_id,
                                      status="vulnerable", their_product="apache-tomcat"))
        s.commit()
        yield s


def strip(report):
    return {k: v for k, v in report.items() if k not in ("generated_at",)}


def test_chunked_lookups_give_the_same_report(session, monkeypatch):
    whole = reconcile.run(session)
    monkeypatch.setattr(reconcile, "_IN_CHUNK", 2)
    assert strip(reconcile.run(session)) == strip(whole)
    assert whole["tally"].get("agree_vulnerable") == 2 * len(CVES)


def test_no_statement_carries_more_than_one_chunk_of_ids(session, monkeypatch):
    monkeypatch.setattr(reconcile, "_IN_CHUNK", 3)
    widest = []

    def count(conn, cursor, statement, params, context, executemany):
        if " IN (" in statement:
            widest.append(len(params or ()))

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", count)
    try:
        reconcile.run(session)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert widest and max(widest) <= 3, widest


def test_the_limit_still_keeps_the_highest_scores(session, monkeypatch):
    monkeypatch.setattr(reconcile, "_IN_CHUNK", 2)
    seen = []
    real = reconcile._chunks

    def spy(values):
        values = list(values)
        seen.append(values)
        return real(values)

    monkeypatch.setattr(reconcile, "_chunks", spy)
    reconcile.run(session, limit_findings=2)
    # the CVE lookup is for the two top-scoring findings, both on the last CVE
    assert sorted(set(seen[-1])) == [CVES[-1]]


def test_chunks_are_distinct_and_sorted(monkeypatch):
    monkeypatch.setattr(reconcile, "_IN_CHUNK", 2)
    assert list(reconcile._chunks(["b", "a", "b", "c"])) == [["a", "b"], ["c"]]
