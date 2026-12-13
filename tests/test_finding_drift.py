"""Remove findings whose CVE and plane are no longer tracked."""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs.resolve import _prune_stale_findings
from app.models import Confidence, Finding, FindingState


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'f.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def add(s, cve_id, plane="corporate", state=FindingState.OPEN.value,
        state_by=None, reason=None):
    s.add(Finding(cve_id=cve_id, plane=plane,
                  confidence=Confidence.VULNERABLE.value, score=50.0,
                  state=state, state_by=state_by, state_reason=reason,
                  first_seen=datetime(2026, 9, 1), last_seen=datetime(2026, 9, 1)))


def count(s):
    return s.execute(select(func.count()).select_from(Finding)).scalar()


# ------------------------------------------------------------ removing drift


def test_a_finding_the_run_did_not_produce_is_removed(session):
    add(session, "CVE-2020-0001")
    session.commit()

    removed, kept = _prune_stale_findings(session, seen_keys=set())
    session.commit()
    assert (removed, kept) == (1, 0)
    assert count(session) == 0


def test_a_finding_the_run_produced_is_left_alone(session):
    add(session, "CVE-2026-0001")
    session.commit()

    removed, kept = _prune_stale_findings(
        session, seen_keys={("CVE-2026-0001", "corporate")})
    session.commit()
    assert (removed, kept) == (0, 0)
    assert count(session) == 1


def test_only_the_plane_that_vanished_is_removed(session):
    """A CVE can stop touching one plane while still touching the other."""
    add(session, "CVE-2026-0001", plane="corporate")
    add(session, "CVE-2026-0001", plane="product")
    session.commit()

    removed, _kept = _prune_stale_findings(
        session, seen_keys={("CVE-2026-0001", "corporate")})
    session.commit()
    assert removed == 1
    planes = set(session.execute(select(Finding.plane)).scalars())
    assert planes == {"corporate"}


# ------------------------------- a decision is never undone by a prune


@pytest.mark.parametrize("state", [FindingState.ACCEPTED.value,
                                   FindingState.CLOSED.value])
def test_a_decided_finding_survives_even_when_stale(session, state):
    """The load-bearing rule. Accepting a risk must not be undone because a
    collection quirk dropped the CVE off the board."""
    add(session, "CVE-2020-0001", state=state, state_by=r"DOMAIN\analyst",
        reason="accepted, compensating control in place")
    session.commit()

    removed, kept = _prune_stale_findings(session, seen_keys=set())
    session.commit()
    assert (removed, kept) == (0, 1)
    row = session.execute(select(Finding)).scalar_one()
    assert row.state == state
    assert row.state_reason == "accepted, compensating control in place"


def test_a_reopened_finding_that_someone_touched_still_survives(session):
    """State is back to open, but state_by records that a person acted on it -
    the audit trail is the thing being protected, not the state."""
    add(session, "CVE-2020-0002", state=FindingState.OPEN.value,
        state_by=r"DOMAIN\analyst", reason="REOPENED. Previous decision: ...")
    session.commit()

    removed, kept = _prune_stale_findings(session, seen_keys=set())
    session.commit()
    assert (removed, kept) == (0, 1)
    assert count(session) == 1


def test_decided_and_undecided_stale_findings_are_handled_separately(session):
    add(session, "CVE-2020-0001")
    add(session, "CVE-2020-0002", state=FindingState.ACCEPTED.value,
        state_by=r"DOMAIN\analyst", reason="risk accepted")
    add(session, "CVE-2020-0003")
    session.commit()

    removed, kept = _prune_stale_findings(session, seen_keys=set())
    session.commit()
    assert (removed, kept) == (2, 1)
    assert session.execute(select(Finding.cve_id)).scalar_one() == "CVE-2020-0002"


def test_pruning_nothing_is_not_an_error(session):
    removed, kept = _prune_stale_findings(session, seen_keys=set())
    assert (removed, kept) == (0, 0)


def test_the_run_reports_what_it_pruned():
    """A prune nobody can see is how a table quietly loses rows."""
    import inspect

    from app.jobs import resolve
    source = inspect.getsource(resolve.run)
    assert "stale_removed" in source
    assert "stale_kept_for_their_decision" in source
