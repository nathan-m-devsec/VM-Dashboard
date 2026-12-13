"""A supplier we cannot watch must not look like one we watched in vain.

Banning an ordinary-word alias stops it matching prose and costs the supplier
entirely. Two examples are Atlas, whose alias matches MongoDB Atlas advisories, and
Cascade, whose only alias is the English verb.

Both were reviewed with the estate owner and ACCEPTED - no distinctive string
was available. That makes them recorded decisions rather than outstanding
tasks, and the whole point of recording them is that they stay visible.

The failure this guards against is quiet, in both senses. A vendor with no
matches renders as "Quiet · 30d", which reads as reassurance: the feeds looked
and saw nothing. For these two the feeds were never asked. Showing them as
quiet would convert an accepted blind spot into a false comfort, which is
exactly the class of lie this board exists to prevent.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.matching import (ACCEPTED_BLIND_SPOTS, QUALIFIED_ALIASES,
                               UNMATCHABLE_PENDING_A_REAL_ALIAS, alias_hits)
from app.db import Base
from app.models import Vendor
from app.routes.vendors import STATES, vendors


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'b.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def vendor(s, name, aliases, tier=2):
    s.add(Vendor(name=name, aliases=aliases, tier=tier, touches="something",
                 owner_team="Team", category="saas", active=True))
    s.flush()


def by_name(s):
    return {v["name"]: v for v in vendors(session=s)["vendors"]}


# ------------------------------------------------- it is not shown as quiet

def test_a_blind_spot_is_not_reported_as_quiet(session):
    """The regression. Zero matches for these two is not evidence of calm."""
    vendor(session, "Atlas", ["atlas"])
    row = by_name(session)["Atlas"]
    assert row["state"] == "unwatched"
    assert row["state_label"] != STATES["quiet"]["label"]
    assert "Quiet" not in row["state_label"]


def test_a_genuinely_quiet_vendor_still_reads_as_quiet(session):
    """The new state must not swallow the ordinary one."""
    vendor(session, "Okta", ["okta"], tier=1)
    assert by_name(session)["Okta"]["state"] == "quiet"


def test_the_row_carries_its_own_reason(session):
    """So the page never has to paraphrase, and a reader can judge the
    trade-off rather than take it on trust."""
    vendor(session, "Atlas", ["atlas"])
    why = by_name(session)["Atlas"]["blind_spot"]
    assert "MongoDB Atlas" in why
    assert "would not be caught by name" in why


def test_an_ordinary_vendor_carries_no_reason(session):
    vendor(session, "Okta", ["okta"], tier=1)
    assert by_name(session)["Okta"]["blind_spot"] is None


def test_the_state_is_checked_before_the_match_count(session):
    """A blind spot always has zero matches, so ordering decides which state
    wins. If the count were checked first every one of them would read quiet."""
    vendor(session, "Cascade", ["cascade"], tier=3)
    row = by_name(session)["Cascade"]
    assert row["matches"] == 0 and row["state"] == "unwatched"


# --------------------------------------------------- the record stays honest

def test_every_accepted_blind_spot_explains_itself():
    for name, why in ACCEPTED_BLIND_SPOTS.items():
        assert len(why) > 60, f"{name} needs a reason a reader can act on"
        assert name.lower() in why.lower() or "alias" in why.lower()


def test_an_accepted_blind_spot_really_cannot_be_matched():
    """The record must describe reality. If someone adds a qualified form and
    forgets to remove the entry, this fails rather than leaving the page
    claiming a blind spot that no longer exists."""
    for name in ACCEPTED_BLIND_SPOTS:
        assert alias_hits(f"{name} has confirmed a breach", [name, name.lower()]) is None


def test_closing_one_means_removing_it_from_both_places():
    """Adding a qualified form without deleting the entry would leave the
    supply page reporting a blind spot that had been fixed."""
    for name in ACCEPTED_BLIND_SPOTS:
        forms = QUALIFIED_ALIASES.get(name.lower())
        assert forms == (), (
            f"{name} has qualified forms {forms} - it is watchable again, so "
            "remove it from ACCEPTED_BLIND_SPOTS")


def test_the_membership_set_matches_the_record():
    assert set(UNMATCHABLE_PENDING_A_REAL_ALIAS) == set(ACCEPTED_BLIND_SPOTS)


def test_the_state_table_describes_the_new_state():
    """The supply page prints STATES verbatim in its legend."""
    assert "unwatched" in STATES
    assert "quiet" not in STATES["unwatched"]["label"].lower()
