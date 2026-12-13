"""Amazon Linux ALAS, and the RPM parsing shared with Red Hat.

The estate carries 7,326 Amazon Linux package rows across 15 hosts and the
console flags them, but NVD does not publish Amazon's package builds - so
there was never anything to compare an installed 4.14.355-284.741.amzn2
against, and every one of those verdicts sat unanswerable.

Amazon publishes no machine-readable index (JSON and OVAL both 403), so this
reads the open RSS feed and fetches only the advisory pages inside the
collection window. The window filter running BEFORE any page fetch is what
keeps a run at ~150 requests instead of ~6,400.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.collectors import rpm
from app.collectors.amazon_linux import AmazonLinuxCollector

PAGE = """
<html><body>
New Packages: aarch64: &nbsp; iperf3-3.19.1-1.amzn2023.0.1.aarch64
src: &nbsp; iperf3-3.19.1-1.amzn2023.0.1.src
x86_64: &nbsp; iperf3-3.19.1-1.amzn2023.0.1.x86_64
&nbsp; iperf3-debuginfo-3.19.1-1.amzn2023.0.1.x86_64
</body></html>
"""


def rss(published: str, advisory="ALAS2023-2026-2070", package="iperf3",
        cve="CVE-2026-71217"):
    return f"""<rss><channel><item>
      <title>{advisory} (important): {package}</title>
      <link>https://alas.aws.amazon.com/AL2023/{advisory}.html</link>
      <pubDate>{published}</pubDate>
      <description>{cve}</description>
    </item></channel></rss>"""


def cutoff(days=30):
    return datetime.now(timezone.utc) - timedelta(days=days)


# ------------------------------------------------------------ the feed filter


def test_a_recent_advisory_is_kept():
    got = list(AmazonLinuxCollector._recent(
        rss("Mon, 31 Aug 2026 18:58:00 GMT"), "AL2023",
        datetime(2026, 8, 1, tzinfo=timezone.utc)))
    assert len(got) == 1
    advisory_id, package, link, _when, cves = got[0]
    assert advisory_id == "ALAS2023-2026-2070"
    assert package == "iperf3"
    assert cves == ["CVE-2026-71217"]
    assert link.endswith("ALAS2023-2026-2070.html")


def test_an_old_advisory_is_dropped_before_any_page_is_fetched():
    """The whole cost control. 6,400 advisories exist and ~150 are in window."""
    got = list(AmazonLinuxCollector._recent(
        rss("Mon, 31 Aug 2020 18:58:00 GMT"), "AL2023",
        datetime(2026, 8, 1, tzinfo=timezone.utc)))
    assert got == []


def test_an_unparseable_date_is_skipped_rather_than_crashing_the_feed():
    got = list(AmazonLinuxCollector._recent(rss("not a date"), "AL2023", cutoff()))
    assert got == []


def test_an_item_with_no_cve_yields_no_cves():
    got = list(AmazonLinuxCollector._recent(
        rss("Mon, 31 Aug 2026 18:58:00 GMT", cve="no cve here"), "AL2023",
        datetime(2026, 8, 1, tzinfo=timezone.utc)))
    assert got[0][4] == []


def test_a_title_that_is_not_an_alas_line_is_ignored():
    body = "<rss><item><title>Something else</title><link>x</link>" \
           "<pubDate>Mon, 31 Aug 2026 18:58:00 GMT</pubDate></item></rss>"
    assert list(AmazonLinuxCollector._recent(body, "AL2023", cutoff())) == []


# ------------------------------------------------------------- the page parse


def test_builds_are_read_from_the_advisory_page():
    builds = AmazonLinuxCollector._builds(PAGE)
    assert "iperf3-3.19.1-1.amzn2023.0.1.x86_64" in builds
    assert "iperf3-debuginfo-3.19.1-1.amzn2023.0.1.x86_64" in builds


def test_builds_become_ranges_tagged_amzn2023():
    """The rebuild counter after the tag is kept, and it is the whole point.

    "3.19.1-1.amzn2023.0.1" and "3.19.1-1.amzn2023.0.2" are different builds
    and only one of them carries the fix. Truncating both to "3.19.1-1" made
    them equal, which is how 69 host/CVE pairs - 15% of every miss on the
    board - read as patched when Rapid7 said they were not.
    """
    ranges = rpm.ranges("Amazon", AmazonLinuxCollector._builds(PAGE))
    assert {r["platform"] for r in ranges} == {"amzn2023"}
    assert ("Iperf3", "3.19.1-1.amzn2023.0.1") in {
        (r["product"], r["end_excluding"]) for r in ranges}


def test_two_rebuilds_of_one_version_are_two_different_builds():
    """The regression this exists for: same version-release, different rebuild."""
    from app.core.versions import rpm_below_fixed

    older, newer = "2.10.4-1.amzn2023.0.12", "2.10.4-1.amzn2023.0.13"
    assert rpm_below_fixed(older, [newer]) is True
    assert rpm_below_fixed(newer, [newer]) is False
    assert rpm_below_fixed(newer, [older]) is False


def test_a_page_with_no_builds_yields_nothing():
    assert AmazonLinuxCollector._builds("<html>nothing here</html>") == []


# ------------------------------------------------ the two streams stay apart


@pytest.mark.parametrize("build,platform", [
    ("kernel-4.14.355-284.741.amzn2.x86_64", "amzn2"),
    ("iperf3-3.19.1-1.amzn2023.0.1.x86_64", "amzn2023"),
])
def test_each_release_gets_its_own_stream_tag(build, platform):
    assert {r["platform"] for r in rpm.ranges("Amazon", [build])} == {platform}


def test_an_al2_fix_does_not_reach_an_al2023_build():
    """amzn2 is a substring of amzn2023, so this needed an anchored match."""
    from datetime import datetime

    from app.core.confidence import AssetView, _platform_ok

    def host(version):
        return AssetView(hostname="h", site="s", plane="corporate", vendor="Amazon",
                         product="Iperf3", version=version,
                         last_scanned_at=datetime(2026, 9, 1), agent_present=True,
                         credentialed_scan=True)

    assert _platform_ok(host("3.19.1-1.amzn2023.0.1"), "amzn2") is False
    assert _platform_ok(host("4.14.355-284.741.amzn2"), "amzn2") is True


# ----------------------------------------------------- it is its own vendor


def test_the_collector_is_registered_in_the_collector_set():
    import inspect

    from app.jobs import collect
    assert "AmazonLinuxCollector" in inspect.getsource(collect.build_collectors)


def test_amazon_advisories_are_not_filed_under_red_hat():
    """The RPM branch of the upsert used to stamp "Red Hat" on everything that
    came through it, which would have put every ALAS row under the wrong
    vendor."""
    from app.jobs.collect import PACKAGE_ADVISORY_ORIGINS
    assert {"redhat", "amazon", "ubuntu"} <= PACKAGE_ADVISORY_ORIGINS


# ------------------------------- a distro advisory must not delete NVD's data


def test_distro_ranges_are_merged_with_what_nvd_published():
    """NVD describes a CVE by CPE product; a distro describes the same CVE by
    package build. Both are true and they reach different hosts. Replacing
    would mean the first RHSA naming a CVE silently deleted every Windows SKU
    range NVD had published for it."""
    from app.jobs.collect import _merged_ranges

    nvd = [{"vendor": "microsoft", "product": "windows 10 1607",
            "end_excluding": "10.0.14393.9418"}]
    distro = [{"vendor": "Red Hat", "product": "Kernel", "platform": "el9",
               "end_excluding": "5.14.0-427.42.1"}]
    merged = _merged_ranges(nvd, distro)
    assert {r["product"] for r in merged} == {"windows 10 1607", "Kernel"}


def test_the_same_range_arriving_twice_is_stored_once():
    from app.jobs.collect import _merged_ranges

    rng = [{"vendor": "Red Hat", "product": "Kernel", "platform": "el9",
            "end_excluding": "5.14.0-427.42.1"}]
    assert len(_merged_ranges(rng, list(rng))) == 1


def test_two_streams_of_one_package_are_both_kept():
    from app.jobs.collect import _merged_ranges

    el9 = [{"vendor": "Red Hat", "product": "Kernel", "platform": "el9",
            "end_excluding": "5.14.0-427.42.1"}]
    el7 = [{"vendor": "Red Hat", "product": "Kernel", "platform": "el7",
            "end_excluding": "3.10.0-1160.119.1"}]
    assert len(_merged_ranges(el9, el7)) == 2


def test_merging_into_nothing_still_yields_the_new_ranges():
    from app.jobs.collect import _merged_ranges

    rng = [{"vendor": "Amazon", "product": "Iperf3", "platform": "amzn2023"}]
    assert _merged_ranges(None, rng) == rng
    assert _merged_ranges([], rng) == rng
