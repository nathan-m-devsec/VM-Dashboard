"""The OSV sweep: is a version we actually ship a known-malicious release?

WHY THE VERSION IS SENT. A MAL- record names one poisoned release, not a bad
package. Matching this inventory on NAME alone returns 30 hits and every one
checked was a release either side of the compromised one -- chalk's poisoned
build is 5.6.1 and we hold 4.1.1, ansi-styles' is 6.2.2 and we hold 6.2.1 and
6.2.3. Sending the version makes OSV do the comparison with each ecosystem's own
rules, which is why no version arithmetic lives in our code and none is tested
here. What IS tested is that we always send one.

WHAT CANNOT BE ASKED MUST BE COUNTED. A sweep that skipped the rows it could not
map would report a reassuring zero over an unknown fraction of the estate. The
first live run proved the point: OSV returned one 503, and the unevaluated count
reported 1,000 versions as unchecked rather than clean.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vm"))
import osv_sweep  # noqa: E402


def pkg(name, version, repo="Npm", project="proj-a", **kw):
    row = {"packageName": name, "packageVersion": version,
           "packageRepository": repo, "projectName": project}
    row.update(kw)
    return row


class FakeOsv:
    """Stands in for the HTTP call, and records exactly what was asked."""

    def __init__(self, malicious=(), fail_batches=()):
        self.malicious = set(malicious)          # (ecosystem, name, version)
        self.fail_batches = set(fail_batches)    # batch indexes that raise
        self.seen: list[list[dict]] = []

    def __call__(self, queries):
        idx = len(self.seen)
        self.seen.append(queries)
        if idx in self.fail_batches:
            raise RuntimeError("OSV batch failed after 3 attempts: HTTP 503")
        out = []
        for q in queries:
            key = (q["package"]["ecosystem"], q["package"]["name"], q.get("version"))
            out.append({"vulns": [{"id": "MAL-2025-1"}]} if key in self.malicious
                       else {"vulns": [{"id": "CVE-2026-1"}]})
        return out


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = FakeOsv(**kw)
        monkeypatch.setattr(osv_sweep, "_query", f)
        return f
    return install


# --- the version is always sent ---

def test_every_query_carries_a_version(fake):
    f = fake()
    osv_sweep.sweep([pkg("chalk", "4.1.1"), pkg("debug", "4.3.2")])
    assert all("version" in q for q in f.seen[0])
    assert {q["version"] for q in f.seen[0]} == {"4.1.1", "4.3.2"}


def test_a_clean_version_of_a_compromised_package_is_not_a_hit(fake):
    """The whole reason this exists: chalk was compromised, 5.6.1 was the
    poisoned build, and 4.1.1 is not it."""
    f = fake(malicious=[("npm", "chalk", "5.6.1")])
    res = osv_sweep.sweep([pkg("chalk", "4.1.1")])
    assert res["malicious_versions"] == 0


def test_the_poisoned_version_is_a_hit(fake):
    fake(malicious=[("npm", "chalk", "5.6.1")])
    res = osv_sweep.sweep([pkg("chalk", "5.6.1")])
    assert res["malicious_versions"] == 1
    assert res["hits"][0]["osv_ids"] == ["MAL-2025-1"]


def test_only_mal_records_count(fake):
    """OSV returns ordinary CVEs for most of these packages -- 790 of this
    inventory's names carry one. Those belong to the Advisories view."""
    fake()                                  # every lookup returns a CVE, no MAL
    res = osv_sweep.sweep([pkg("lodash", "4.17.21")])
    assert res["malicious_versions"] == 0


# --- what cannot be asked is counted ---

def test_an_unmappable_ecosystem_is_counted_not_dropped(fake):
    f = fake()
    res = osv_sweep.sweep([pkg("jquery", "1.2.3", repo="Bower")])
    assert res["versions_checked"] == 0
    assert res["unevaluated_count"] == 1
    assert "Bower" in res["unevaluated"][0]["reason"]
    assert f.seen == []


def test_a_row_with_no_version_is_counted_not_guessed(fake):
    fake()
    res = osv_sweep.sweep([pkg("mystery", None)])
    assert res["unevaluated_count"] == 1
    assert "no version" in res["unevaluated"][0]["reason"]


def test_a_failed_batch_is_unchecked_not_clean(fake):
    """The first live sweep hit a 503 on one batch of 21. Counting those 1,000
    versions as clean would have been a lie told quietly."""
    rows = [pkg(f"p{i}", "1.0.0") for i in range(3)]
    fake(fail_batches=[0])
    res = osv_sweep.sweep(rows)
    assert res["malicious_versions"] == 0
    assert res["lookup_failures"] == 3
    assert res["unevaluated_count"] == 3
    assert all("lookup failed" in u["reason"] for u in res["unevaluated"])


def test_a_failure_does_not_abandon_the_remaining_batches(fake, monkeypatch):
    monkeypatch.setattr(osv_sweep, "BATCH", 2)
    rows = [pkg("a", "1"), pkg("b", "1"), pkg("c", "1"), pkg("d", "1")]
    fake(malicious=[("npm", "c", "1")], fail_batches=[0])
    res = osv_sweep.sweep(rows)
    assert res["lookup_failures"] == 2
    assert res["malicious_versions"] == 1


# --- shape and sizing ---

def test_identical_versions_across_projects_are_asked_once(fake):
    """~40,000 inventory rows hold ~20,000 distinct versions: the same package
    appears once per project. Asking per row would double the sweep."""
    f = fake()
    rows = [pkg("lodash", "4.17.21", project=f"proj-{i}") for i in range(10)]
    res = osv_sweep.sweep(rows)
    assert len(f.seen[0]) == 1
    assert res["versions_checked"] == 1
    assert res["inventory_rows"] == 10


def test_a_hit_names_every_project_that_pulls_it(fake):
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    res = osv_sweep.sweep([pkg("bad-pkg", "1.0.0", project="alpha"),
                           pkg("bad-pkg", "1.0.0", project="beta")])
    hit = res["hits"][0]
    assert hit["projects"] == ["alpha", "beta"]
    assert hit["project_count"] == 2


def test_direct_and_used_are_carried_so_a_reader_can_triage(fake):
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    res = osv_sweep.sweep([
        pkg("bad-pkg", "1.0.0", project="a", relation="Direct", usage="Used"),
        pkg("bad-pkg", "1.0.0", project="b", relation="Transitive", usage="Unused")])
    hit = res["hits"][0]
    assert hit["direct"] == 1 and hit["used"] == 1


def test_dev_only_is_true_only_when_every_row_is_a_dev_dependency(fake):
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    both = osv_sweep.sweep([
        pkg("bad-pkg", "1.0.0", project="a", isDevDependency=True),
        pkg("bad-pkg", "1.0.0", project="b", isDevDependency=False)])
    assert both["hits"][0]["dev_only"] is False


def test_the_worst_hit_sorts_first(fake):
    fake(malicious=[("npm", "x", "1"), ("npm", "y", "1")])
    res = osv_sweep.sweep([
        pkg("x", "1", project="a"),
        pkg("y", "1", project="b", relation="Direct", usage="Used")])
    assert [h["name"] for h in res["hits"]] == ["y", "x"]


def test_yarn_and_gradle_map_onto_the_registries_they_resolve_from(fake):
    f = fake()
    osv_sweep.sweep([pkg("left-pad", "1.0.0", repo="Yarn"),
                     pkg("com.google.guava:guava", "32.0", repo="Gradle")])
    ecos = {q["package"]["ecosystem"] for q in f.seen[0]}
    assert ecos == {"npm", "Maven"}


def test_batches_are_split_at_the_configured_size(fake, monkeypatch):
    monkeypatch.setattr(osv_sweep, "BATCH", 2)
    f = fake()
    res = osv_sweep.sweep([pkg(f"p{i}", "1.0.0") for i in range(5)])
    assert [len(b) for b in f.seen] == [2, 2, 1]
    assert res["calls"] == 3


# ------------------------------------------------- when the evidence was taken

"""A hit is only as current as the scan that found it.

bable-loader's project was last scanned 111 days ago, so "we ship this" is
really "we shipped this in June". The view says so, and the figure it says it
with is the OLDEST scan across the projects holding the package -- the weakest
evidence is what the row actually rests on.
"""


def test_the_oldest_scan_is_carried_not_the_newest(fake):
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    res = osv_sweep.sweep([
        pkg("bad-pkg", "1.0.0", project="a", scanDate="2026-06-12T00:00:00Z"),
        pkg("bad-pkg", "1.0.0", project="b", scanDate="2026-09-30T00:00:00Z")])
    hit = res["hits"][0]
    assert hit["oldest_scan"] == "2026-06-12T00:00:00Z"
    assert hit["newest_scan"] == "2026-09-30T00:00:00Z"


def test_a_never_scanned_row_reports_no_scan_rather_than_today(fake):
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    res = osv_sweep.sweep([pkg("bad-pkg", "1.0.0", project="a")])
    assert res["hits"][0]["oldest_scan"] is None


def test_the_registry_and_relation_reach_the_row(fake):
    """The view shows Checkmarx's registry name, not OSV's ecosystem: the
    reader is looking for the thing they saw in the Packages view."""
    fake(malicious=[("npm", "bad-pkg", "1.0.0")])
    res = osv_sweep.sweep([
        pkg("bad-pkg", "1.0.0", repo="Npm", relation="Direct", usage="Used")])
    hit = res["hits"][0]
    assert hit["repository"] == "Npm" and hit["ecosystem"] == "npm"
    assert hit["relation"] == "Direct"


# -------------------------------------------- how strongly the record matched

"""Three strengths of match, and the view must not render them alike.

Found by triaging a real row. bable-loader looked identical to fsevents on the
page, and they are not the same claim at all:

  fsevents 1.1.3   MAL-2023-462 gives introduced 1.0.0, fixed 1.2.11. Our
                   version is inside it. A finding.
  bable-loader     MAL-2025-15314 flags the package with no version bound. npm
                   removed the malicious 1.0.0/1.0.1 in 2017 and left an empty
                   "security holding package" at 0.0.1-security, which is what
                   we resolve. A reference worth deleting, not malware running.

The trap is that ">=0 with no fix" is a whole-package flag wearing a range's
clothes -- the first implementation read it as a version range and called the
inert stub a finding.
"""


def osv_record(versions=None, ranges=None):
    aff = {"package": {"ecosystem": "npm", "name": "x"}}
    if versions:
        aff["versions"] = versions
    if ranges:
        aff["ranges"] = [{"type": "SEMVER", "events": ranges}]
    return {"affected": [aff]}


def test_an_explicit_version_list_is_an_exact_match():
    basis, evidence = osv_sweep._match_basis(osv_record(versions=["5.6.1"]))
    assert basis == "exact" and evidence == ["5.6.1"]


def test_a_bounded_range_is_a_version_match():
    basis, evidence = osv_sweep._match_basis(
        osv_record(ranges=[{"introduced": "1.0.0"}, {"fixed": "1.2.11"}]))
    assert basis == "range" and evidence == [">=1.0.0 <1.2.11"]


def test_an_unbounded_range_is_a_whole_package_flag():
    """">=0, never fixed" matches every version that has ever existed, so it
    narrows nothing and must not read as a version match."""
    basis, evidence = osv_sweep._match_basis(osv_record(ranges=[{"introduced": "0"}]))
    assert basis == "package" and evidence == ["all versions"]


def test_a_record_with_no_version_information_is_a_whole_package_flag():
    assert osv_sweep._match_basis(osv_record())[0] == "package"


def test_an_unreadable_record_does_not_default_to_the_stronger_reading():
    assert osv_sweep._match_basis({})[0] == "package"


def test_version_matches_sort_above_package_level_leads(fake, monkeypatch):
    monkeypatch.setattr(osv_sweep, "_record", lambda i, m: (
        osv_record(ranges=[{"introduced": "1.0.0"}, {"fixed": "2.0.0"}])
        if i == "MAL-RANGE" else osv_record()))

    class Two(FakeOsv):
        def __call__(self, queries):
            self.seen.append(queries)
            return [{"vulns": [{"id": "MAL-PKG" if q["package"]["name"] == "a"
                                else "MAL-RANGE"}]} for q in queries]

    monkeypatch.setattr(osv_sweep, "_query", Two())
    res = osv_sweep.sweep([pkg("a", "1.0.0"), pkg("b", "1.5.0")])
    assert [h["name"] for h in res["hits"]] == ["b", "a"]
    assert res["version_specific"] == 1 and res["package_level"] == 1
