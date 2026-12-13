"""The KEV banner's CVE drawer.

A banner count can disagree with the CVE lookup (the console sweep alone) and
with the Analyst page (per CVE, per plane). /api/cve/{id}/hosts lists the hosts behind the banner's number, says
where each one's evidence comes from, keeps Rapid7's two feeds apart, and names
the CVE beside it that is on the same machines. An estate shaped like PHP2Shell's.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import scanner_reports
from app.core.scanner_reports import ScannerReports
from app.db import Base
from app.models import Asset, Cve, Finding
from app.routes import threats

NOW = datetime(2026, 10, 26, 12)
SWEEP_AT = datetime(2026, 10, 26, 8, 54)
VERDICTS_AT = datetime(2026, 10, 26, 19, 20)
PAIR = ("CVE-2026-109618", "CVE-2026-109619")
UPSTREAM = [{"vendor": "php", "product": "php", "start_including": s, "end_excluding": e}
            for s, e in (("7.3.0", "8.2.35"), ("8.3.0", "8.3.36"), ("8.4.0", "8.4.27"), ("8.5.0", "8.5.12"))]
UBUNTU = [{"vendor": "Ubuntu", "product": "php8.1-cli", "platform": "ubuntu:22.04",
           "end_excluding": "8.1.2-1ubuntu2.28"}]
SURY = "+ubuntu22.04.1+deb.sury.org+1"

ESTATE = [  # host, plane, vendor, product, version
    ("demo-mac-02", "corporate", "PHP", "PHP", "8.5.5"),              # both feeds report it
    ("demo-mac-03", "corporate", "PHP", "PHP", "8.5.11"),                 # the sweep reports it
    ("jdo-laptop", "corporate", "Ubuntu", "php8.2", "8.2.25-1" + SURY),  # Rapid7 silent
    ("demo-mac-01", "corporate", "Google", "Chrome", "141.0"),             # no PHP row at all
    ("clean-mac", "corporate", "PHP", "PHP", "8.5.12"),
    ("ubu", "corporate", "Ubuntu", "php8.1-cli", "8.1.2-1ubuntu2.28"),
    ("demo-file-03", "product", "Ubuntu", "php8.1-cli", "8.1.33-1" + SURY),
]


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for host, plane, vendor, product, version in ESTATE:
            s.add(Asset(hostname=host, site="UK", plane=plane, vendor=vendor, product=product, source_system="rapid7",
                        version=version, last_scanned_at=NOW, agent_present=True,
                        credentialed_scan=True, assessed_for_vulns=True,
                        os_release="Ubuntu Linux 22.04" if vendor == "Ubuntu" else "Apple Mac OS X 27.0.1"))
        for cve_id in PAIR:
            s.add(Cve(cve_id=cve_id, vendor="php", product="php", cvss_score=9.2,
                      fixed_versions=["8.2.35", "8.3.36", "8.4.27", "8.5.12"],
                      affected_ranges=UPSTREAM + UBUNTU, description="PHP2Shell."))
            s.add(Finding(cve_id=cve_id, plane="corporate", confidence="vulnerable", asset_count=4, evidence={}))
            s.add(Finding(cve_id=cve_id, plane="product", confidence="vulnerable", asset_count=1, evidence={}))
        s.commit()
        reports(monkeypatch, sweep={"demo-mac-02", "demo-mac-03"}, verdicts={"demo-mac-01", "demo-mac-02"})
        yield s


def reports(monkeypatch, *, sweep, verdicts):
    feeds = {"sweep": (SWEEP_AT, {(h, c): {"php"} for h in sweep for c in PAIR}),
             "verdicts": (VERDICTS_AT, {(h, c): {"php"} for h in verdicts for c in PAIR})}
    pairs = {}
    for _, own in feeds.values():
        for key, products in own.items():
            pairs.setdefault(key, set()).update(products)
    made = ScannerReports(pairs, SWEEP_AT, feeds=feeds)
    monkeypatch.setattr(scanner_reports, "load", lambda session: made)


def drawer(session, cve_id=PAIR[0], compare=None):
    return threats.cve_hosts(cve_id, session=session, compare=compare)


def test_the_hosts_add_up_to_the_banners_number(session):
    d = drawer(session)
    assert d["total"] == d["counted_at_resolve"] == 5
    assert d["by_source"] == {"both": 2, "version": 2, "rapid7": 0, "rapid7_unlisted": 1, "rapid7_elsewhere": 0}
    by_host = {h["hostname"]: h for h in d["hosts"]}
    assert by_host["jdo-laptop"]["third_party"] == "deb.sury.org"
    assert by_host["demo-mac-01"]["source"] == "rapid7_unlisted"
    assert by_host["demo-file-03"]["plane"] == "product"
    assert d["third_party"] == ["deb.sury.org"]
    corporate = next(p for p in d["planes"] if p["plane"] == "corporate")
    assert corporate["buckets"] == {"affected": 4, "unsupported": 0, "unknown": 0, "absent": 2}


def test_rapid7s_two_feeds_are_kept_apart(session):
    """The lookup's 2 is the sweep; the board's 3 is both feeds."""
    r7 = drawer(session)["rapid7"]
    assert r7["hosts"] == 3
    feeds = {f["feed"]: f for f in r7["feeds"]}
    assert [f["feed"] for f in r7["feeds"]] == ["sweep", "verdicts"]
    assert [h["hostname"] for h in feeds["sweep"]["hosts"]] == ["demo-mac-02", "demo-mac-03"]
    assert [h["hostname"] for h in feeds["verdicts"]["hosts"]] == ["demo-mac-01", "demo-mac-02"]
    assert feeds["sweep"]["at"] == "2026-10-26T08:54:00Z"
    assert all(h["board"] == "affected" for f in r7["feeds"] for h in f["hosts"])


def test_a_host_rapid7_reports_that_the_board_clears_says_so(session, monkeypatch):
    reports(monkeypatch, sweep={"demo-mac-02"}, verdicts={"clean-mac"})
    feeds = {f["feed"]: f for f in drawer(session)["rapid7"]["feeds"]}
    assert feeds["verdicts"]["hosts"] == [{"hostname": "clean-mac", "board": "absent"}]


def test_the_cve_beside_it_on_the_same_hosts_is_named(session):
    assert drawer(session, compare=",".join(PAIR))["same_hosts_as"] == ["CVE-2026-109619"]
    # A PHP 8.5-only flaw reaches two of the five: not the same machines.
    session.add(Cve(cve_id="CVE-2026-1", vendor="php", product="php", fixed_versions=["8.5.12"],
                    affected_ranges=UPSTREAM[3:]))
    session.add(Finding(cve_id="CVE-2026-1", plane="corporate", confidence="vulnerable", asset_count=2))
    session.flush()
    assert drawer(session, compare="CVE-2026-1")["same_hosts_as"] == []


def test_a_decided_plane_is_shown_and_not_counted(session):
    product = session.query(Finding).filter_by(cve_id=PAIR[0], plane="product").one()
    product.state = "accepted"
    session.flush()
    d = drawer(session)
    assert d["total"] == d["counted_at_resolve"] == 4
    assert [(p["plane"], p["counted"]) for p in d["planes"]] == [("corporate", True), ("product", False)]


def test_one_machine_under_two_spellings_is_one_host(session):
    """A machine reported under two spellings of its name is counted once,
    so the drawer's host list matches the row it opens from."""
    session.add(Asset(hostname="DEMO-MAC-02", site="UK", plane="corporate", vendor="PHP", product="PHP", source_system="rapid7",
                      version="8.5.5", last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                      assessed_for_vulns=True, os_release="Apple Mac OS X 27.0.1"))
    session.flush()
    assert drawer(session)["total"] == 5
    corporate = session.query(Finding).filter_by(cve_id=PAIR[0], plane="corporate").one()
    assets = threats.threat_assets(corporate.id, session=session, limit=500)
    assert next(g for g in assets["groups"] if g["key"] == "affected")["count"] == 4


def test_an_unknown_cve_is_a_404(session):
    with pytest.raises(HTTPException) as err:
        drawer(session, "CVE-2026-0")
    assert err.value.status_code == 404


def test_a_product_groups_hosts_add_its_planes(session):
    """The Analyst group said 5 (its largest finding) beside a banner of 7."""
    out = threats.threat_groups(session=session, plane=None, confidence=None, state=None, since="all", q=None)
    php = next(g for g in out["groups"] if g["product"] == "PHP")
    assert (php["count"], php["max_assets"], php["hosts"]) == (4, 4, 5)


def test_the_banner_opens_the_drawer_and_the_queue_takes_a_link():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    look = (root / "app/static/look.js").read_text(encoding="utf-8")
    analyst = (root / "app/templates/analyst.html").read_text(encoding="utf-8")
    assert 'data-cve="${esc(r.cve_id)}"' in look and "/api/cve/${encodeURIComponent(row.cve_id)}/hosts" in look
    assert "/queue#q=${encodeURIComponent(cve)}&since=all&view=flat" in look
    assert "function fromHash()" in analyst and "g.hosts" in analyst
    # Rapid7's layout: figures, then tables; versions break at + ~ : - only.
    assert 'class="nx-cvstats"' in look and "[...d.hosts].sort(nxHostOrder)" in look
    assert "nxVersion(h.version)" in look and "nxHostName(h.hostname)" in look
    # While the hosts load, a turning ring says so: a faint pulse does not
    # read as loading.
    css = (root / "app/static/look.css").read_text(encoding="utf-8")
    assert '<div class="loading nx-loading" role="status"><span class="nx-spin" aria-hidden="true">' in look
    assert ".look-next .nx-spin {" in css and "animation:nxspin .8s linear infinite" in css
