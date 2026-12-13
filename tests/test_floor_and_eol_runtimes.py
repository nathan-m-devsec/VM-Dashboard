"""Two things the board did not say, and two it got wrong.

1. Rapid7's sweep keeps 200 host names per check beside the true count.
   CVE-2026-100202: Rapid7 555 hosts, 195 named, the board 53 - with no sign
   the number could be higher. A count built from the names is now marked as a
   floor ("53+") wherever an undecided host may be among the unnamed.

2. demo-file-03 and -05 serve PHP 7.4 through Apache from deb.sury.org, a
   release upstream stopped fixing in 2022. For PHP2Shell the board said
   "version unknown"; it now says "unsupported release". And it was worse
   than quiet:
     * sury's epoch ("1:7.4.33") sorted above Ubuntu 22.04's 8.1.2 fix, so
       two CVEs read "confirmed absent" on those servers;
     * the CVE is filed under vendor "PHP", which no host's packages carry,
       so the product plane - where both servers are - was never looked at.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, recommended_action, resolve, why_text)
from app.core.eol import RuntimeSupport, is_third_party_build, runtime_release
from app.core.scanner_reports import ScannerReports
from app.db import Base

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
SURY_74 = "1:7.4.33-5+ubuntu22.04.1+deb.sury.org+1"
PHP_CYCLES = {"php": {"7.4": "2022-11-28", "8.1": "2025-12-31", "8.3": "2027-12-31",
                      "5.6": True}}


def host(name, product, version, *, vendor="Ubuntu", os_release="Ubuntu Linux 22.04",
         plane="product"):
    return AssetView(hostname=name, site="UK", plane=plane, vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, os_release=os_release)


# PHP2Shell as the board holds it: no NVD record yet, only distributions' fixes.
PHP2SHELL = CveView(
    cve_id="CVE-2026-109618", vendor="PHP", product="PHP", fixed_versions=[], cvss_score=None,
    affected_ranges=[
        {"vendor": "Ubuntu", "product": "php7.4-cli", "platform": "ubuntu:20.04",
         "end_excluding": "7.4.3-4ubuntu2.29+esm5"},
        {"vendor": "Ubuntu", "product": "libapache2-mod-php7.4", "platform": "ubuntu:22.04",
         "end_excluding": "8.1.2-1ubuntu2.28"},
        {"vendor": "Ubuntu", "product": "php8.3-cli", "platform": "ubuntu:24.04",
         "end_excluding": "8.3.6-0ubuntu0.24.04.13"},
    ])


# ------------------------------------------------------- placing a runtime

@pytest.mark.parametrize("product,version,expected", [
    ("php7.4-cli", SURY_74, ("php", "7.4")),
    ("libapache2-mod-php7.4", SURY_74, ("php", "7.4")),
    ("libphp8.3-embed", "8.3.26-1+ubuntu24.04.1+deb.sury.org+1", ("php", "8.3")),
    ("php7.4", SURY_74, ("php", "7.4")),
    # php-common's version (2:94) is the packaging's, not PHP's.
    ("php-common", "2:94+ubuntu22.04.1+deb.sury.org+2", None),
    # The distributions' own PHP is theirs to support, for as long as the OS
    # release is: Ubuntu 20.04's 7.4 under ESM, RHEL 9's 8.0.
    ("php7.4-cli", "7.4.3-4ubuntu2.29+esm5", None),
    ("php8.3-cli", "8.3.6-0ubuntu0.24.04.12", None),
    ("Php Cli", "8.0.30-8.el9_8.1", None),
])
def test_only_third_party_php_builds_are_placed(product, version, expected):
    assert runtime_release(product, version) == expected


def test_end_of_life_is_read_not_guessed():
    support = RuntimeSupport(PHP_CYCLES, today=date(2026, 10, 25))
    assert support.ended("php7.4-cli", SURY_74) == ("PHP 7.4", "2022-11-28")
    assert support.ended("php8.3-cli", "8.3.26-1+deb.sury.org+1") is None      # supported
    assert support.ended("php5.6-cli", "5.6.40-1+deb.sury.org+1") == ("PHP 5.6", "")
    assert support.ended("php7.2-cli", "7.2.34-1+deb.sury.org+1") is None      # source silent
    assert RuntimeSupport({}).ended("php7.4-cli", SURY_74) is None


# ---------------------------------------- a distribution's fix, a third-party build

def test_ubuntus_fix_does_not_decide_a_sury_build():
    """Was False ("not affected"): 1:7.4.33 sorts above 8.1.2 on the epoch."""
    server = host("demo-file-03", "libapache2-mod-php7.4", SURY_74)
    assert is_third_party_build(server.version)
    assert _asset_verdict(server, PHP2SHELL) is None


def test_ubuntus_own_build_is_still_compared():
    laptop = host("ACMEIE-LAP-DEMO-002", "php8.3-cli", "8.3.6-0ubuntu0.24.04.12",
                  os_release="Ubuntu Linux 24.04", plane="corporate")
    assert _asset_verdict(laptop, PHP2SHELL) is True


# ------------------------------------------------------- unsupported release

def servers():
    return AssetIndex([
        host("demo-file-03", "libapache2-mod-php7.4", SURY_74),
        host("demo-file-03", "php7.4-cli", SURY_74),
        host("demo-file-05", "libapache2-mod-php7.4", "1:7.4.33-6+ubuntu22.04.1+deb.sury.org+1"),
        host("rt-ThinkPad", "php8.3-cli", "8.3.6-0ubuntu0.24.04.13", os_release="Ubuntu Linux 24.04"),
    ])


def test_an_unsupported_release_is_said_not_left_as_an_unknown():
    state, ev = resolve(PHP2SHELL, servers(), CoverageIndex([]),
                        runtimes=RuntimeSupport(PHP_CYCLES))
    assert state is Confidence.PRESENT_VERSION_UNKNOWN          # no verdict is invented
    assert ev["hosts_on_unsupported_release"] == 2
    assert ev["unsupported_releases"] == "PHP 7.4 (upstream support ended 2022-11-28)"
    assert "deb.sury.org" in why_text(state, PHP2SHELL, ev)
    assert "supported release" in recommended_action(state, PHP2SHELL, ev)
    # Not "a distribution's own build with no advisory": sury is not Ubuntu.
    assert not ev.get("distro_builds_without_advisory")


def test_without_the_eol_run_nothing_is_claimed():
    _, ev = resolve(PHP2SHELL, servers(), CoverageIndex([]))
    assert "hosts_on_unsupported_release" not in ev


def test_a_vulnerable_finding_still_names_its_unsupported_hosts():
    estate = AssetIndex([
        host("ACMEIE-LAP-DEMO-002", "php8.3-cli", "8.3.6-0ubuntu0.24.04.12", os_release="Ubuntu Linux 24.04"),
        host("akm-laptop", "php7.4-cli", "1:7.4.33-14+ubuntu22.04.1+deb.sury.org+1",
             os_release="Ubuntu Linux 24.04"),
    ])
    state, ev = resolve(PHP2SHELL, estate, CoverageIndex([]), runtimes=RuntimeSupport(PHP_CYCLES))
    assert state is Confidence.VULNERABLE and ev["version_resolved_below_fixed"] == 1
    assert ev["hosts_on_unsupported_release"] == 1


# ------------------------------------------------------------ Rapid7 floors

def windows(name):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor="Microsoft",
                     product="Windows 10 1607", version=None, last_scanned_at=NOW,
                     agent_present=True, credentialed_scan=True,
                     os_release="Microsoft Windows 10 1607")


WIN = CveView(cve_id="CVE-2026-100202", vendor="microsoft", product="windows 10 1607",
              fixed_versions=[], affected_ranges=[], cvss_score=8.8)


def reports(named, capped=None, product="msft"):
    return ScannerReports({(h.lower(), WIN.cve_id): {product} for h in named}, NOW,
                          capped or {})


def test_a_count_built_from_capped_names_is_a_floor():
    estate = AssetIndex([windows("A"), windows("B"), windows("C")])
    r = reports(["A"], {WIN.cve_id: [("msft", 195, 555)]})
    assert r.unnamed(WIN) == (1, 555)            # hosts Rapid7 names, from any source
    state, ev = resolve(WIN, estate, CoverageIndex([]), reports=r)
    assert state is Confidence.VULNERABLE and ev["rapid7_reported_hosts"] == 1
    assert ev["count_is_a_floor"] is True
    # B and C are undecided and unnamed: at most 2 more here.
    assert (ev["rapid7_hosts_named"], ev["rapid7_hosts_in_all"], ev["rapid7_unnamed_here_at_most"]) \
        == (1, 555, 2)
    assert "up to 2 more host(s) here may have it: this count is a floor" in why_text(state, WIN, ev)


def test_names_from_reconcile_count_as_named():
    """CVE-2026-113341: the sweep kept 196 names of 483, but reconcile's
    per-host verdicts named 480 - so at most 3 are unnamed, and where Rapid7
    names every host it counts there is no floor at all."""
    everyone = [f"H{i}" for i in range(5)]
    estate = AssetIndex([windows(h) for h in everyone] + [windows("X")])
    r = reports(everyone, {WIN.cve_id: [("msft", 2, 5)]})
    assert r.unnamed(WIN) is None
    _, ev = resolve(WIN, estate, CoverageIndex([]), reports=r)
    assert "count_is_a_floor" not in ev

    r = reports(everyone[:4], {WIN.cve_id: [("msft", 2, 5)]})
    _, ev = resolve(WIN, estate, CoverageIndex([]), reports=r)
    assert ev["count_is_a_floor"] and ev["rapid7_unnamed_here_at_most"] == 1   # not 2


def test_no_floor_when_rapid7_named_everyone():
    estate = AssetIndex([windows("A"), windows("B")])
    _, ev = resolve(WIN, estate, CoverageIndex([]), reports=reports(["A"]))
    assert "count_is_a_floor" not in ev


def test_no_floor_when_every_undecided_host_is_already_counted():
    estate = AssetIndex([windows("A"), windows("B")])
    _, ev = resolve(WIN, estate, CoverageIndex([]),
                    reports=reports(["A", "B"], {WIN.cve_id: [("msft", 195, 555)]}))
    assert "count_is_a_floor" not in ev and "rapid7_hosts_in_all" not in ev


def test_another_products_cap_says_nothing_here():
    """A capped Edge check is no reason to doubt a Chrome count."""
    r = reports(["A"], {WIN.cve_id: [("google-chrome", 195, 555)]})
    assert r.unnamed(WIN) is None


def test_an_unknown_is_told_but_has_no_count_to_floor():
    estate = AssetIndex([windows("A"), windows("B")])
    state, ev = resolve(WIN, estate, CoverageIndex([]),
                        reports=reports(["Z"], {WIN.cve_id: [("msft", 195, 555)]}))
    assert state is Confidence.PRESENT_VERSION_UNKNOWN
    assert ev["rapid7_hosts_in_all"] == 555 and "count_is_a_floor" not in ev


# ------------------------------------------------------------ on the board

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_the_row_says_at_least_and_unsupported():
    from app.models import Finding
    from app.routes.threats import _row

    floor = Finding(cve_id=WIN.cve_id, plane="corporate", confidence="vulnerable",
                    asset_count=53, evidence={"count_is_a_floor": True}, first_seen=NOW)
    row = _row(floor, None, False, [])
    assert (row["assets"], row["asset_count_is_floor"]) == ("53+", True)

    eol = Finding(cve_id=PHP2SHELL.cve_id, plane="product", confidence="present_version_unknown",
                  asset_count=3, evidence={"hosts_on_unsupported_release": 2}, first_seen=NOW)
    row = _row(eol, None, True, [])
    assert row["confidence_label"] == "Present, unsupported release"
    assert row["confidence_key"] == "unk1"                       # still filtered as an unknown


def test_every_plane_holding_a_named_host_is_resolved(session, monkeypatch):
    """Filed under vendor "PHP"; the servers' packages say "Ubuntu"."""
    from app.core import scanner_reports
    from app.jobs import resolve as resolve_job
    from app.models import Asset, Cve, Finding, KevEntry

    monkeypatch.setattr(scanner_reports, "load", lambda s: None)
    session.add(Cve(cve_id=PHP2SHELL.cve_id, vendor="PHP", product="PHP",
                    affected_ranges=PHP2SHELL.affected_ranges))
    session.add(KevEntry(cve_id=PHP2SHELL.cve_id, name="PHP2Shell", source="vulncheck"))
    for name, plane, os_release, product, version in (
            ("ACMEIE-LAP-DEMO-002", "corporate", "Ubuntu Linux 24.04", "php8.3-cli", "8.3.6-0ubuntu0.24.04.12"),
            ("demo-file-03", "product", "Ubuntu Linux 22.04", "libapache2-mod-php7.4", SURY_74)):
        session.add(Asset(hostname=name, site="UK", plane=plane, vendor="Ubuntu", product=product,
                          version=version, source_system="test", last_scanned_at=NOW,
                          agent_present=True, credentialed_scan=True, os_release=os_release))
    session.commit()

    resolve_job.run(session)
    found = {f.plane: f.confidence for f in session.execute(select(Finding)).scalars()}
    assert found == {"corporate": "vulnerable", "product": "present_version_unknown"}


def test_the_eol_check_lists_runtimes_and_counts_each_host_once(session, monkeypatch):
    from app.jobs import eol_check
    from app.models import Asset

    def add(name, product, version, os_release):
        session.add(Asset(hostname=name, site="UK", plane="product", vendor="Ubuntu",
                          product=product, version=version, source_system="test",
                          last_scanned_at=NOW, agent_present=True, credentialed_scan=True,
                          os_release=os_release))

    add("demo-file-03", "php7.4-cli", SURY_74, "Ubuntu Linux 22.04")
    add("demo-file-03", "php8.1-cli", "8.1.29-1+ubuntu22.04.1+deb.sury.org+1", "Ubuntu Linux 22.04")
    add("old-box", "php7.4-cli", SURY_74, "Ubuntu Linux 18.04")
    add("rt-ThinkPad", "php8.3-cli", "8.3.6-0ubuntu0.24.04.13", "Ubuntu Linux 24.04")
    session.commit()
    catalogues = {"php": PHP_CYCLES["php"],
                  "ubuntu": {"18.04": "2023-05-31", "22.04": "2027-06-01", "24.04": "2029-05-31"}}
    monkeypatch.setattr(eol_check, "cycles_for", lambda http, product: catalogues.get(product, {}))

    out = eol_check.run(session, today=date(2026, 10, 25))
    rows = {(r["product"], r["cycle"]): r for r in out["runtimes_unsupported"]}
    assert rows[("PHP", "7.4")]["hostnames"] == ["demo-file-03", "old-box"]
    assert rows[("PHP", "8.1")]["hosts"] == 1
    assert out["hosts_on_unsupported_runtimes"] == 2
    # old-box is on a dead Ubuntu AND a dead PHP: one host, not two.
    assert out["hosts_unpatchable"] == 2
    assert out["runtime_cycles"]["php"]["7.4"] == "2022-11-28"


def test_the_wall_and_the_resolver_read_the_stored_run(session):
    from app.jobs.eol_check import runtime_support
    from app.models import JobRun
    from app.routes.wall import unpatchable, unpatchable_hosts

    assert runtime_support(session) is None and unpatchable_hosts(session) is None
    session.add(JobRun(job="eol-check", trigger="manual", status="ok", started_at=NOW,
                       summary={"releases_unsupported": [],
                                "runtimes_unsupported": [{"product": "PHP", "cycle": "7.4",
                                                          "hosts": 2, "eol": "2022-11-28"}],
                                "hosts_unpatchable": 2, "runtime_cycles": PHP_CYCLES}))
    session.commit()
    assert unpatchable(session)[0]["product"] == "PHP" and unpatchable_hosts(session) == 2
    assert runtime_support(session).ended("php7.4-cli", SURY_74) == ("PHP 7.4", "2022-11-28")
