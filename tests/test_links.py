"""Source links. A wrong link is worse than none - it looks like a check."""
from __future__ import annotations

from app.core import links


def test_nvd_link_only_for_real_cve_ids():
    assert links.nvd("CVE-2026-59114") == "https://nvd.nist.gov/vuln/detail/CVE-2026-59114"
    assert links.nvd("GHSA-abcd-efgh-ijkl") is None
    assert links.nvd("") is None


def test_advisory_link_recognises_rhsa_and_ghsa():
    assert links.advisory("RHSA-2026:7714") == "https://access.redhat.com/errata/RHSA-2026:7714"
    assert links.advisory("GHSA-r75f-5x8p-qvmc") == (
        "https://github.com/advisories/GHSA-r75f-5x8p-qvmc"
    )
    assert links.advisory("SVRT-2304") is None
    assert links.advisory(None) is None


def test_for_cve_puts_the_vendor_advisory_first():
    out = links.for_cve(
        "CVE-2026-7714", advisory_id="RHSA-2026:7714", vendor="Red Hat", on_kev=True
    )
    assert out[0]["label"] == "Vendor advisory"
    assert "access.redhat.com/errata" in out[0]["url"]
    assert {l["label"] for l in out} >= {"NVD", "CISA KEV", "Red Hat CVE page"}


def test_for_cve_omits_sources_that_do_not_apply():
    out = links.for_cve("CVE-2026-1111", on_kev=False, has_epss=False)
    labels = {l["label"] for l in out}
    assert "CISA KEV" not in labels
    assert "FIRST EPSS" not in labels
    assert "NVD" in labels


def test_for_cve_never_repeats_a_url():
    out = links.for_cve(
        "CVE-2026-2222",
        advisory_url="https://nvd.nist.gov/vuln/detail/CVE-2026-2222",
        on_kev=True,
        has_epss=True,
    )
    urls = [l["url"] for l in out]
    assert len(urls) == len(set(urls))


def test_best_returns_the_single_most_useful_link():
    assert links.best("CVE-2026-3333", advisory_id="RHSA-2026:1") == (
        "https://access.redhat.com/errata/RHSA-2026:1"
    )
    # With no advisory, the database entry is the next best thing.
    assert links.best("CVE-2026-3333") == "https://nvd.nist.gov/vuln/detail/CVE-2026-3333"
    # Nothing linkable at all is None, not a broken URL.
    assert links.best("not-a-cve") is None


def test_epss_link_is_the_call_the_collector_actually_makes():
    """So a disputed score can be re-fetched, not just taken on trust."""
    url = links.epss("CVE-2026-4444")
    assert url.startswith("https://api.first.org/data/v1/epss?cve=CVE-2026-4444")
    assert "scope=time-series" in url


def test_a_news_url_is_not_treated_as_an_advisory():
    """The enrich job clears these; nothing should reintroduce one."""
    from app.jobs.enrich import ADVISORY_HOSTS

    news = "https://www.cisa.gov/news-events/alerts/2026/08/31/cisa-adds-two-known"
    assert not any(host in news for host in ADVISORY_HOSTS)

    real = "https://access.redhat.com/errata/RHSA-2026:7714"
    assert any(host in real for host in ADVISORY_HOSTS)
