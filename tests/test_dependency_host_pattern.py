"""A recorded dependency's host pattern is wildcards, not a regex.

It was a regex typed into a browser prompt and run against every hostname on
every load of the Software register. Measured on this machine: `(a+)+$` takes
1.0 s against a 24-character name and doubles with each character after, so a
35-character hostname costs about half an hour of the request thread -- the
page frozen for everybody, from one mistyped pattern.

Wildcards (`demo-dc-*`) cannot backtrack like that, and are what anyone wanted to
type anyway. These tests pin the matching, the rejection of regex syntax on the
way in, and that the worst case stays fast.
"""
from __future__ import annotations

import time

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import SoftwareDependency
from app.routes.software import _dep_matches, add_dependency


def dep(pattern=None, hosts=None):
    return SoftwareDependency(vendor_key="google", product_key="chrome", vendor="Google",
                              product="Chrome", required_by="Apache NiFi",
                              host_pattern=pattern, host_list=hosts)


# ------------------------------------------------------------------ matching

@pytest.mark.parametrize("pattern,host,expected", [
    ("demo-dc-*", "demo-dc-01", True),
    ("demo-dc-*", "DEMO-DC-01.acme.test", True),      # case and domain ignored
    ("demo-dc-*", "xdemo-dc-01", False),              # whole name, not a substring
    ("demo-dc-??", "demo-dc-01", True),
    ("demo-dc-??", "demo-dc-001", False),
    ("ws-*, srv-uk-*", "srv-uk-db1", True),       # comma = alternatives
    ("ws-* srv-uk-*", "ws-0042", True),           # a space works the same
    ("ws-*, srv-uk-*", "srv-ie-db1", False),
])
def test_wildcards_match_the_whole_short_name(pattern, host, expected):
    assert _dep_matches(dep(pattern), host) is expected


def test_no_pattern_and_no_list_means_wherever_it_is_installed():
    assert _dep_matches(dep(), "anything-at-all")


def test_an_explicit_host_list_still_works_alongside():
    d = dep("demo-dc-*", ["build-07"])
    assert _dep_matches(d, "build-07.acme.test")
    assert _dep_matches(d, "demo-dc-02")
    assert not _dep_matches(d, "build-08")


def test_the_worst_wildcard_is_still_instant():
    """The regex equivalent of this runs for minutes. Generous bound: the real
    figure is well under a millisecond."""
    hostile = dep("*a*a*a*a*a*a*a*a*a*a*a*a*b")
    t = time.perf_counter()
    assert not _dep_matches(hostile, "a" * 63)    # 63: the longest DNS label
    assert time.perf_counter() - t < 0.5


# ---------------------------------------------------------------- the way in

@pytest.mark.parametrize("pattern", [
    "(a+)+$",          # the catastrophic one
    "^demo-dc-",         # the example the old prompt itself suggested
    r"demo-dc-\d+",
    "ws|srv",
    "srv-[0-9]",
])
def test_regex_syntax_is_refused_with_a_reason(pattern):
    """Refused rather than stored: as wildcards these would silently match
    nothing forever, which looks exactly like a dependency nobody needs."""
    with pytest.raises(HTTPException) as e:
        add_dependency({"product": "Chrome", "required_by": "NiFi",
                        "host_pattern": pattern}, session=None)
    assert e.value.status_code == 400
    assert "wildcards, not a regex" in e.value.detail


def test_an_overlong_pattern_is_refused():
    with pytest.raises(HTTPException) as e:
        add_dependency({"product": "Chrome", "required_by": "NiFi",
                        "host_pattern": "a" * 201}, session=None)
    assert e.value.status_code == 400


def test_a_wildcard_pattern_is_stored(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'deps.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        out = add_dependency({"product": "Chrome", "required_by": "Apache NiFi",
                              "host_pattern": "demo-dc-*, ws-*"}, session=s)
        assert out["ok"]
        assert s.get(SoftwareDependency, out["id"]).host_pattern == "demo-dc-*, ws-*"
