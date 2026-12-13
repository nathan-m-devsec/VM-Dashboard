"""Hosts running an OS nobody patches any more.

This is the one exposure the confidence resolver structurally cannot express.
It asks "is this build below the published fix"; on an end-of-life release
there is no fix to be below, so a CVE against a dead OS resolves exactly like a
patched host. Every collector is blind the same way - vendors publish only for
supported releases, so the feeds go quiet and quiet reads as clean.
"""
from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.eol import is_eol, release_of
from app.db import Base
from app.jobs.eol_check import estate_releases
from app.models import Asset

TODAY = date(2026, 9, 7)


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'e.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add(s, hostname, product, version, os_release=None):
    s.add(Asset(hostname=hostname, site="Demo Internal - Gateway", plane="corporate",
                vendor="Linux", product=product, version=version,
                source_system="test", last_scanned_at=datetime(2026, 9, 1),
                agent_present=True, credentialed_scan=True,
                os_release=os_release))


# ------------------------------------------------------------ placing a host


@pytest.mark.parametrize("version,expected", [
    ("5.14.0-687.42.1.el9_8", ("rhel", "9")),
    ("6.12.0-211.49.1.el10_2", ("rhel", "10")),
    ("3.10.0-1160.119.1.el7", ("rhel", "7")),
    ("4.14.355-284.741.amzn2", ("amazon-linux", "2")),
    ("3.19.1-1.amzn2023.0.1", ("amazon-linux", "2023")),
    ("7.1.1.47-1.fc40", ("fedora", "40")),
])
def test_a_stream_tag_places_the_release(version, expected):
    assert release_of(version, None) == expected


def test_el9_underscore_streams_are_placed():
    """RHEL writes the minor stream as "el9_8". A trailing word boundary never
    matches there, so el9 and el10 hosts went unplaced while el7 - which ends
    the string - placed fine."""
    assert release_of("5.14.0-687.42.1.el9_8", None) == ("rhel", "9")


def test_the_os_string_places_an_ubuntu_host():
    """Debian versions carry no stream tag at all."""
    assert release_of("1:0.5.0-1ubuntu22.04.1", "Ubuntu Linux 22.04") == ("ubuntu", "22.04")


def test_a_host_that_cannot_be_placed_is_left_alone():
    assert release_of("152.0.7977.65", "Microsoft Windows Server 2019") is None
    assert release_of(None, None) is None


# ------------------------------------------------------------ reading the date


@pytest.mark.parametrize("value,expected", [
    ("2025-05-13", True),
    ("2026-06-30", True),
    ("2029-06-30", False),
    (True, True),
    (False, False),
])
def test_end_of_life_dates(value, expected):
    assert is_eol(value, TODAY) is expected


@pytest.mark.parametrize("value", ["", None, "not-a-date", 42])
def test_an_unreadable_date_is_unknown_never_a_guess(value):
    """Calling a supported host unsupported is its own kind of wrong."""
    assert is_eol(value, TODAY) is None


# ------------------------------------- the dominant stream, not any stream


def test_a_compat_package_does_not_condemn_the_host(session):
    """The load-bearing test. 38 hosts here carry 927 el9 packages and one or
    two el7 ones - libnl and falcon-sensor, third-party builds made against the
    older stream. Counting any tag reported 38 machines on a release that died
    in 2024, and none of them existed."""
    for i in range(20):
        add(session, "rhel9-host", f"pkg{i}", "5.14.0-687.42.1.el9_8")
    add(session, "rhel9-host", "libnl", "1.1.4-3.el7")
    add(session, "rhel9-host", "falcon-sensor", "7.29.0-17106.el7")
    session.commit()

    found = estate_releases(session)
    assert ("rhel", "9") in found
    assert ("rhel", "7") not in found


def test_a_genuine_el7_host_is_still_found(session):
    """Guarding against compat packages must not hide a real old machine."""
    for i in range(20):
        add(session, "old-host", f"pkg{i}", "3.10.0-1160.119.1.el7")
    session.commit()
    assert ("rhel", "7") in estate_releases(session)


def test_the_os_string_beats_the_package_tags(session):
    """It describes the machine; a tag describes one package built for it."""
    add(session, "ubu", "libbpf0", "1:0.5.0-1ubuntu22.04.1", "Ubuntu Linux 22.04")
    add(session, "ubu", "somerpm", "1.0-1.el7", "Ubuntu Linux 22.04")
    session.commit()

    found = estate_releases(session)
    assert ("ubuntu", "22.04") in found
    assert ("rhel", "7") not in found


def test_a_host_with_nothing_placeable_is_not_reported(session):
    add(session, "win", "Chrome", "152.0.7977.65", "Microsoft Windows Server 2019")
    session.commit()
    assert estate_releases(session) == {}


def test_each_host_is_counted_once_per_release(session):
    for i in range(5):
        add(session, "h1", f"pkg{i}", "7.1.1.47-1.fc40")
    session.commit()
    assert estate_releases(session)[("fedora", "40")] == {"h1"}


# ------------------------------------------------ the finding reaches the board


def test_the_wall_reads_the_stored_eol_run(session):
    """Read from the stored run, never recomputed: placing a release needs a
    call to endoflife.date, and a page render must not depend on a third party
    being up."""
    from app.models import JobRun
    from app.routes.wall import unpatchable

    session.add(JobRun(job="eol-check", trigger="manual", status="ok",
                       started_at=datetime(2026, 9, 7, 12, 0),
                       summary={"releases_unsupported": [
                           {"product": "fedora", "cycle": "40", "hosts": 5,
                            "eol": "2025-05-13"}]}))
    session.commit()

    rows = unpatchable(session)
    assert rows == [{"product": "fedora", "cycle": "40", "hosts": 5,
                     "eol": "2025-05-13"}]


def test_no_eol_run_yet_shows_nothing_rather_than_failing(session):
    from app.routes.wall import unpatchable
    assert unpatchable(session) == []


def test_a_failed_eol_run_is_not_shown(session):
    """A run that errored has no findings to report, and showing its empty
    summary would read as "nothing is end of life"."""
    from app.models import JobRun
    from app.routes.wall import unpatchable

    session.add(JobRun(job="eol-check", trigger="manual", status="error",
                       started_at=datetime(2026, 9, 7, 12, 0),
                       error="endoflife.date unreachable", summary={}))
    session.commit()
    assert unpatchable(session) == []


def test_the_newest_successful_run_wins(session):
    from app.models import JobRun
    from app.routes.wall import unpatchable

    for day, hosts in ((5, 99), (7, 16)):
        session.add(JobRun(job="eol-check", trigger="manual", status="ok",
                           started_at=datetime(2026, 9, day, 12, 0),
                           summary={"releases_unsupported": [
                               {"product": "fedora", "cycle": "40",
                                "hosts": hosts, "eol": "2025-05-13"}]}))
    session.commit()
    assert unpatchable(session)[0]["hosts"] == 16
