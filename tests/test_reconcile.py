"""The Rapid7 cross-check.

The rule that matters is `classify`: which combinations of their verdict and
ours count as a disagreement. Getting that wrong would either hide real misses
or drown the report in false ones, and either way the report would be useless.
"""
from __future__ import annotations

import pytest

from app.collectors.rapid7_vulns import cve_from
from app.jobs import reconcile as r


# ------------------------------------------------------- reading their ids


@pytest.mark.parametrize("vuln_id,expected", [
    ("google-chrome-cve-2026-84323", "CVE-2026-84323"),
    ("msft-cve-2019-1234", "CVE-2019-1234"),
    ("CVE-2021-44228", "CVE-2021-44228"),
    ("apache-httpd-cve-2017-9798", "CVE-2017-9798"),
])
def test_cve_is_recovered_from_the_check_id(vuln_id, expected):
    assert cve_from(vuln_id) == expected


@pytest.mark.parametrize("vuln_id", [
    "ssl-static-key-ciphers",
    "cifs-smb-signing-not-required",
    "tls-untrusted-ca",
    "certificate-common-name-mismatch",
    "ftp-plaintext-auth",
    None,
    "",
])
def test_configuration_checks_yield_no_cve(vuln_id):
    """These are real findings, but they are not CVEs and have nothing to
    reconcile against. Inventing a CVE for them would fabricate disagreement."""
    assert cve_from(vuln_id) is None


def test_a_year_like_number_alone_is_not_a_cve():
    assert cve_from("policy-2026-baseline") is None


# ------------------------------------------------------------- the rule


def test_both_vulnerable_is_agreement():
    assert r.classify("vulnerable", True) == r.AGREE_VULNERABLE


def test_both_clear_is_agreement():
    assert r.classify("invulnerable", False) == r.AGREE_CLEAR


def test_they_say_vulnerable_and_we_say_absent_is_a_miss():
    """The case this whole job exists to surface."""
    assert r.classify("vulnerable", False) == r.WE_MISS


def test_we_say_vulnerable_and_they_say_clear_is_an_overcall():
    assert r.classify("invulnerable", True) == r.WE_OVERCALL


@pytest.mark.parametrize("theirs", ["vulnerable", "invulnerable"])
def test_an_unresolved_version_is_not_counted_as_a_disagreement(theirs):
    """PRESENT_VERSION_UNKNOWN is us saying "I do not know", not "no".
    Scoring it as a miss would blame the matcher for missing coverage."""
    assert r.classify(theirs, None) == r.WE_UNSURE


@pytest.mark.parametrize("ours", [True, False, None])
def test_no_verdict_from_them_is_never_a_disagreement(ours):
    """Rapid7 not checking something says nothing about whether we are right."""
    assert r.classify(None, ours) == r.NOT_COVERED


def test_only_the_two_real_disagreements_are_flagged():
    assert set(r.DISAGREEMENTS) == {r.WE_MISS, r.WE_OVERCALL}


def test_every_outcome_has_a_label_a_human_can_read():
    outcomes = {r.AGREE_VULNERABLE, r.AGREE_CLEAR, r.WE_MISS,
                r.WE_OVERCALL, r.WE_UNSURE, r.NOT_COVERED, r.OTHER_PRODUCT}
    assert set(r.VERDICT_LABELS) == outcomes
    assert all(r.VERDICT_LABELS[o] for o in outcomes)


def test_classify_covers_every_combination():
    """No combination may fall through to an unnamed outcome."""
    named = set(r.VERDICT_LABELS)
    for theirs in ("vulnerable", "invulnerable", None):
        for ours in (True, False, None):
            for same in (True, False):
                assert r.classify(theirs, ours, same_product=same) in named


# ------------------------------------------------- the product dimension

from app.collectors.rapid7_vulns import product_from  # noqa: E402


@pytest.mark.parametrize("vuln_id,expected", [
    ("microsoft-edge-cve-2026-78985", "microsoft-edge"),
    ("google-chrome-cve-2026-84323", "google-chrome"),
    ("msft-cve-2019-1234", "msft"),
    ("apache-httpd-cve-2017-9798", "apache-httpd"),
])
def test_the_product_is_read_from_the_check_id(vuln_id, expected):
    assert product_from(vuln_id) == expected


def test_a_bare_cve_id_names_no_product():
    assert product_from("CVE-2021-44228") is None
    assert product_from("ssl-static-key-ciphers") is None


@pytest.mark.parametrize("theirs,ours", [
    ("vulnerable", False),
    ("vulnerable", True),
    ("invulnerable", True),
])
def test_a_different_product_is_never_scored_as_a_disagreement(theirs, ours):
    """The bug this fixes: NVD records a shared Chromium CVE against
    google/chrome, Rapid7 raises the same CVE on Microsoft Edge, and both are
    right. Counting that as a miss manufactured tens of thousands of them."""
    assert r.classify(theirs, ours, same_product=False) == r.OTHER_PRODUCT


def test_other_product_is_not_in_the_disagreement_set():
    assert r.OTHER_PRODUCT not in r.DISAGREEMENTS


class _Cve:
    def __init__(self, vendor, product, affected_ranges=None):
        self.vendor, self.product = vendor, product
        # _same_product now asks about every product the advisory names, and
        # those live in the ranges.
        self.affected_ranges = affected_ranges


def test_edge_against_a_chrome_cve_used_to_be_excluded_and_no_longer_is():
    """This assertion was correct when it was written and is not any more.

    The exclusion was added because including Edge "manufactured tens of
    thousands of false disagreements" - true when our verdict came from
    comparing Edge's build number against Chrome's. chromium_family_verdict now
    judges the family on the shared major, which is the fix for exactly that,
    and by_product deliberately reaches Edge for a Chrome advisory. Both sides
    hold a real verdict, so refusing to compare them left the cross-check
    silent on 22,577 pairs - and silent about the one piece of matching built
    for this case.

    If this turns out wrong, we_overcall is where it shows up.
    """
    assert r._same_product(_Cve("google", "chrome"), "microsoft-edge") is True


def test_chrome_matches_a_chrome_cve():
    assert r._same_product(_Cve("google", "chrome"), "google-chrome") is True


def test_an_unnamed_product_falls_back_to_judging_on_the_cve():
    """Rapid7 ids like "msft-cve-..." name no product; refusing to compare them
    would throw away most of the check."""
    assert r._same_product(_Cve("google", "chrome"), None) is True


# ------------------------------- every product the advisory names, not just one


def _windows_cve():
    """Filed under one SKU, naming another in its ranges - the normal shape now."""
    return _Cve("microsoft", "windows 10 1607", affected_ranges=[
        {"vendor": "microsoft", "product": "windows 10 1607"},
        {"vendor": "microsoft", "product": "windows server 2022"},
    ])


def test_a_check_for_another_sku_the_advisory_names_is_the_same_product():
    """867 pairs, every one a `vulnerable` verdict, were filed as "not
    comparable" because the console named a SKU the CVE was not FILED under -
    while the advisory named it explicitly."""
    assert r._same_product(_windows_cve(), "microsoft-windows-server-2022") is True


def test_the_filed_product_still_matches():
    assert r._same_product(_windows_cve(), "microsoft-windows-10-1607") is True


def test_a_sku_the_advisory_does_not_name_is_still_a_different_product():
    """Widening must not swallow everything under the vendor."""
    assert r._same_product(_windows_cve(), "microsoft-exchange-server") is False


def test_widening_to_every_named_product_does_not_reach_beyond_the_family():
    """Ranges must not become a back door. An Edge check matches a Chrome
    advisory because both are Chromium, not because the ranges widened."""
    tomcat = _Cve("apache", "tomcat", affected_ranges=[
        {"vendor": "apache", "product": "tomcat"},
        {"vendor": "apache", "product": "coyote"},
    ])
    assert r._same_product(tomcat, "microsoft-edge") is False


def test_a_cve_with_no_product_at_all_is_not_contradicted():
    assert r._same_product(_Cve(None, None), "microsoft-edge") is True


# --------------------------------------------------------- merging verdicts


class _FakeResponse:
    status_code = 200

    def __init__(self, resources):
        self._resources = resources

    def raise_for_status(self):
        return None

    def json(self):
        return {"resources": self._resources}


class _FakeClient:
    def __init__(self, resources):
        self._resources = resources

    def get(self, _url):
        return _FakeResponse(self._resources)


def test_vulnerable_wins_when_a_host_has_several_checks():
    """One check finding it is enough; reporting the milder verdict hides it."""
    from app.collectors.rapid7_vulns import asset_verdicts

    client = _FakeClient([
        {"id": "google-chrome-cve-2026-1001", "status": "invulnerable"},
        {"id": "google-chrome-cve-2026-1001", "status": "vulnerable"},
        {"id": "google-chrome-cve-2026-1001", "status": "invulnerable"},
    ])
    assert asset_verdicts(client, 1)["CVE-2026-1001"][0] == "vulnerable"


def test_the_product_survives_the_merge():
    from app.collectors.rapid7_vulns import asset_verdicts

    client = _FakeClient([{"id": "microsoft-edge-cve-2026-1002", "status": "vulnerable"}])
    assert asset_verdicts(client, 1)["CVE-2026-1002"] == ("vulnerable", "microsoft-edge")


def test_configuration_checks_are_dropped_not_stored():
    from app.collectors.rapid7_vulns import asset_verdicts

    client = _FakeClient([
        {"id": "ssl-static-key-ciphers", "status": "vulnerable"},
        {"id": "google-chrome-cve-2026-1003", "status": "vulnerable"},
    ])
    assert set(asset_verdicts(client, 1)) == {"CVE-2026-1003"}


def test_an_unrecognised_status_is_ignored():
    """Only verdicts we understand may be counted as verdicts."""
    from app.collectors.rapid7_vulns import asset_verdicts

    client = _FakeClient([{"id": "google-chrome-cve-2026-1004", "status": "deferred"}])
    assert asset_verdicts(client, 1) == {}


def test_merged_hostnames_keep_a_record_count():
    """Several console assets share a hostname; the report has to be able to
    say so rather than silently picking one."""
    import inspect
    assert "asset_records" in inspect.getsource(r.collect)


# --------------------------------------------------------------- guardrails


def test_reconciliation_never_writes_a_finding():
    """Advisory only. The moment this edits a Finding it stops being a check
    on the resolver and becomes part of it."""
    import inspect
    src = inspect.getsource(r)
    body = src[src.index("def run("):]
    for forbidden in ("session.add(Finding", "Finding(", ".confidence =", ".state ="):
        assert forbidden not in body, f"reconcile.run writes findings: {forbidden}"


def test_reconciliation_does_not_touch_confidence_states():
    import inspect
    src = inspect.getsource(r)
    assert "Confidence." not in src.split("def run(")[1]


def test_the_collection_replaces_rather_than_appends():
    """A stale verdict from a host that has since been patched would otherwise
    linger and be reported as a permanent disagreement."""
    import inspect
    assert "delete(ExternalVerdict)" in inspect.getsource(r.collect)


# ------------------------------------- one host, several matching packages


def test_unknown_beats_absent_when_a_host_has_both():
    """A host running a patched Log4j 2.17 and an undecidable 2.8 is not clear.
    Letting the negative win reported hosts as safe on the strength of whichever
    copy happened to be read last."""
    assert r._worst(False, None) is None
    assert r._worst(None, False) is None


def test_vulnerable_beats_everything():
    for other in (True, False, None):
        assert r._worst(other, True) is True
        assert r._worst(True, other) is True


def test_the_first_verdict_is_taken_as_is():
    for verdict in (True, False, None):
        assert r._worst(r._MISSING, verdict) is verdict


def test_precedence_does_not_depend_on_order():
    import itertools
    for combo in itertools.permutations([True, False, None]):
        acc = r._MISSING
        for v in combo:
            acc = r._worst(acc, v)
        assert acc is True, f"order {combo} lost the vulnerable verdict"

    for combo in itertools.permutations([False, None]):
        acc = r._MISSING
        for v in combo:
            acc = r._worst(acc, v)
        assert acc is None, f"order {combo} turned unknown into absent"


def test_the_affected_assets_list_uses_the_same_precedence():
    """The drawer's host list had the same flaw; it must rank the same way."""
    from app.routes.threats import _VERDICT_RANK
    assert _VERDICT_RANK[True] > _VERDICT_RANK[None] > _VERDICT_RANK[False]


# ------------------------------- the two exclusions that were no longer earned


def test_edge_against_a_chrome_cve_is_now_compared():
    """This exclusion predates the Chromium family work.

    by_product deliberately reaches Edge and Brave for a Chrome advisory, and
    chromium_family_verdict compares them on the shared major - so BOTH sides
    hold a real verdict. Refusing to compare them left the cross-check silent
    on 22,577 pairs, and silent about the one piece of matching built for
    exactly this case.
    """
    assert r._same_product(_Cve("google", "chrome"), "microsoft-edge") is True


def test_chrome_against_a_chrome_cve_is_unaffected():
    assert r._same_product(_Cve("google", "chrome"), "google-chrome") is True


def test_a_non_browser_microsoft_check_is_still_a_different_product():
    """"microsoft-vs_code" shares a vendor with Edge and is not a browser."""
    assert r._same_product(_Cve("google", "chrome"), "microsoft-vs_code") is False


def test_edge_against_a_non_browser_cve_is_still_a_different_product():
    """Both sides must be Chromium. An Edge check says nothing about Tomcat."""
    assert r._same_product(_Cve("apache", "tomcat"), "microsoft-edge") is False


def test_a_check_naming_only_a_vendor_cannot_contradict_anything():
    """Rapid7's Microsoft bulletin ids are "msft-cve-2019-1234", so
    product_from yields "msft" - a vendor, not a product. 13,396 verdicts carry
    it, and every one was filed as "a different product" when the id simply
    never named one."""
    assert r._same_product(_Cve("microsoft", "sql server 2016"), "msft") is True


def test_the_vendor_only_list_is_explicit_not_inferred():
    """A rule like "looks like a vendor" would quietly swallow real product
    names, so the list stays hand-written.

    This asserted `== {"msft"}` - a frozen value, which fails the moment a
    second vendor is added whether or not the property still holds. Replaced
    with the property the docstring always described, and with the check that
    actually matters: real product ids must NOT be swallowed. That is asserted
    below over the exact check ids Rapid7 uses on this estate.
    """
    assert isinstance(r.VENDOR_ONLY_CHECKS, set)
    assert all(isinstance(x, str) and x for x in r.VENDOR_ONLY_CHECKS)


# Every one of these is a real Rapid7 check id from this estate that names a
# REAL PRODUCT. If any starts being treated as "names nothing", a genuine
# disagreement stops being counted as one.
@pytest.mark.parametrize("check_id", [
    "google-chrome", "microsoft-edge", "apache-tomcat", "jre-vuln",
    "notepad-plus-plus", "7-zip-7-zip", "microsoft-office", "apache-log4j-core",
    "vmware-vmware-tools", "microsoft-sql_server", "microsoft-windows",
    "cisco-anyconnect", "apple-safari", "microsoft-vs_code",
])
def test_a_real_product_check_is_never_treated_as_naming_nothing(check_id):
    assert r._names_no_product(check_id) is False


@pytest.mark.parametrize("check_id", [
    "msft",                 # a vendor
    "mfsa2026-13",          # a Mozilla advisory id
    "rhsa-2026:1234",       # a Red Hat advisory id
    "usn-1234-1",           # an Ubuntu security notice
    "redhat_linux",         # the platform a distro check ran against
    "rocky_linux", "amazon_linux_2023", "amazon-linux-ami-2",
    "eclipseadoptium",      # a JRE distributor
    "apple-osx-webkit",     # macOS, by subsystem
    "apple-osx-kernel",
])
def test_a_token_that_names_no_product_cannot_contradict_one(check_id):
    assert r._names_no_product(check_id) is True


def test_the_advisory_pattern_is_anchored_and_needs_a_digit():
    """Anchored at the start and requiring a digit, so it cannot reach a
    product whose name merely contains an advisory prefix."""
    assert r._names_no_product("mfsa2026-13") is True
    assert r._names_no_product("alas-tools") is False
    assert r._names_no_product("my-mfsa2026-13") is False
    assert r._names_no_product("dsa-manager") is False


def test_a_real_microsoft_product_check_is_still_matched_normally():
    assert r._same_product(_Cve("microsoft", "sql server 2016"),
                           "microsoft-sql_server") is True
