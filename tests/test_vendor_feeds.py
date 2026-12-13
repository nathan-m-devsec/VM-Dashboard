"""Vendor PSIRT feeds for the largest unwired footprints.

Cisco (442 hosts), Oracle (360), Palo Alto (36) and SonicWall (29) had no feed
of their own, so their advisories reached the board only once NVD, KEV or the
news caught up. BeyondTrust (115) was the fifth; its advisory page sits behind
a Cloudflare bot check and is recorded as a gap rather than worked around.

The feeds cover whole companies. What these tests pin is the cut: a row is kept
only when it is about a product the estate runs, and it is filed under the
inventory's OWN product name, because that string is what matches hosts.
"""
from __future__ import annotations

import pytest

from app.collectors.base import CollectorError, _strip_tags
from app.collectors.psirt_rss import (
    FEEDS, OracleSecurityCollector, RssCollector, _newest_first, rss_collectors,
)
from app.jobs.enrich import ADVISORY_HOSTS, UNWIRED_NOTES, VENDOR_FEEDS

FEED = {f["name"]: f for f in FEEDS}


def collector(name: str) -> RssCollector:
    return RssCollector(**FEED[name])


# ------------------------------------------------------------ product rules

@pytest.mark.parametrize("title, product", [
    ("Cisco Secure Client for Windows with Secure Firewall Posture Engine Privilege Escalation",
     "Cisco Secure Client - AnyConnect VPN"),
    ("Cisco AnyConnect Secure Mobility Client for Windows DLL Hijacking",
     "Cisco Secure Client - AnyConnect VPN"),
    ("Cisco Webex Meetings Client Information Disclosure", "Webex"),
    ("Cisco Secure Firewall Adaptive Security Appliance and Secure Firewall Threat Defense "
     "Software SSL VPN Denial of Service", "Adaptive Security Appliance"),
    ("Cisco Adaptive Security Device Manager Remote Code Execution", "Cisco ASDM-IDM Launcher"),
])
def test_cisco_rows_are_filed_under_the_inventorys_product_name(title, product):
    assert collector("Cisco Security Advisories")._product_for(title) == product


@pytest.mark.parametrize("title", [
    "Cisco Catalyst SD-WAN Manager API Authentication Bypass Vulnerability",
    "Cisco IOS XE Software Security Hardening Release: August 2026",
    "Cisco Advance Notification for Publication of October 7, 2026, Security Advisories",
    "Cisco Identity Services Engine Authentication Bypass Vulnerabilities",
])
def test_cisco_rows_for_kit_the_estate_does_not_run_are_skipped(title):
    """Not filed against the vendor: an SD-WAN advisory filed under "Cisco"
    would reach the 436 laptops running the VPN client."""
    assert collector("Cisco Security Advisories")._product_for(title) is None


def test_globalprotect_client_kept_and_firewall_advisories_skipped():
    pan = collector("Palo Alto Networks security advisories")
    assert pan._product_for("CVE-2026-0250 GlobalProtect App: Buffer Overflow (Severity: HIGH)") \
        == "GlobalProtect App"
    assert pan._product_for("CVE-2026-0300 PAN-OS: Denial of Service in GlobalProtect portal") is None


def test_netextender_linux_advisories_never_reach_the_windows_installs():
    """Excluded by construction: the estate's 29 installs are the Windows client."""
    sw = collector("SonicWall PSIRT")
    assert sw._product_for("SonicWall NetExtender Windows Client Multiple Vulnerabilities") \
        == "SonicWall NetExtender"
    assert sw._product_for("SonicWall NetExtender Linux Client Multiple Vulnerabilities") is None
    assert sw._product_for("SonicWall SMA1000 Series Appliances Affected") is None


def test_every_rule_is_lowercased_and_names_a_product():
    for feed in FEEDS:
        c = RssCollector(**feed)
        for rule in c.products:
            assert rule["product"].strip()
            for word in rule["match"] + rule["exclude"]:
                assert word == word.lower().strip() and len(word) > 3


# ------------------------------------------------------------ what a row carries

RSS = """<?xml version="1.0"?><rss version="2.0"><channel>{}</channel></rss>"""
ITEM = "<item><title>{t}</title><link>https://www.oracle.com/security-alerts/{n}</link><description>{d}</description>{p}</item>"


def _feed(*rows):
    return RSS.format("".join(
        ITEM.format(t=t, n=i, d=d, p=f"<pubDate>{p}</pubDate>" if p else "")
        for i, (t, d, p) in enumerate(rows)))


def test_vendor_severity_and_cvss_are_read(monkeypatch):
    pan = collector("Palo Alto Networks security advisories")
    monkeypatch.setattr(pan, "get", lambda *a, **k: _feed(
        ("CVE-2026-0250 GlobalProtect App: Overflow (Severity: CRITICAL)", "", "Fri, 02 Oct 2026 08:00:00 +0000"),
    ))
    (item,) = pan.fetch()
    assert item.extra["severity"] == "critical"
    assert item.cve_id == "CVE-2026-0250"

    sw = collector("SonicWall PSIRT")
    monkeypatch.setattr(sw, "get", lambda *a, **k: _feed(
        ("SonicWall NetExtender Windows Client Multiple Vulnerabilities",
         "1) CVE-2025-1 CVSS Score: 6.1 2) CVE-2025-2 CVSS Score: 9.8", "Tue, 08 Apr 2025 11:00:00 +0000"),
    ))
    (item,) = sw.fetch()
    assert item.extra["cvss_score"] == 9.8, "the highest score decides, not the first"
    assert item.extra["product"] == "SonicWall NetExtender"


def test_an_out_of_order_feed_is_cut_newest_first():
    """SonicWall's feed puts a January 2025 post between two from 2026; a plain
    cut at `limit` would keep old posts and lose new ones."""
    rows = [{"title": "old", "published": "Tue, 07 Jan 2025 16:56:25 +0000"},
            {"title": "undated", "published": None},
            {"title": "new", "published": "Tue, 06 Oct 2026 09:44:00 +0000"},
            {"title": "mid", "published": "Wed, 29 Apr 2026 13:48:39 +0000"}]
    assert [r["title"] for r in _newest_first(rows)] == ["new", "mid", "old", "undated"]


def test_double_escaped_descriptions_are_cleaned_but_quoted_tags_survive():
    # SonicWall: HTML escaped twice, so one pass leaves "<p><span style=...>".
    assert _strip_tags('&lt;p&gt;&lt;span style="x"&gt;1) CVE-2026-1&lt;/span&gt;&lt;/p&gt;') == "1) CVE-2026-1"
    # An advisory that QUOTES a tag is text, and keeps it.
    assert _strip_tags("allows injection of &lt;script&gt; tags") == "allows injection of <script> tags"


# ------------------------------------------------------------ Oracle

def _page(products: str, after: str = "") -> str:
    return (f"<html><body><h2>Affected Products and Versions</h2><table>{products}</table>"
            f"<h2>Risk Matrix Content</h2>{after}</body></html>")


def test_oracle_products_come_from_the_affected_products_table():
    page = _page("<tr><td>Oracle Java SE, versions 8u501, 11.0.32</td></tr>"
                 "<tr><td>MySQL Server, versions 8.4.0-8.4.10</td></tr>")
    assert OracleSecurityCollector.products_in(page) == ["JRE", "Java SE Development Kit", "MySQL Server"]


def test_an_oracle_update_without_java_se_is_not_filed_against_java():
    """September 2026 lists GraalVM for JDK under the Java SE heading but not
    Java SE itself."""
    page = _page("<tr><td>Java SE</td><td>Oracle GraalVM for JDK 17, version 23.0.13.1</td></tr>")
    assert OracleSecurityCollector.products_in(page) == []


def test_a_mention_outside_the_table_does_not_count():
    page = _page("<tr><td>Oracle WebLogic Server, versions 14.1.2</td></tr>",
                 after="<p>See also: Oracle Java SE, versions 8u501 notes</p>")
    assert OracleSecurityCollector.products_in(page) == []
    assert OracleSecurityCollector.products_in("<html>Oracle Java SE, versions 8</html>") == []


def test_oracle_files_one_item_per_estate_product(monkeypatch):
    c = OracleSecurityCollector()
    feed = _feed(("Oracle Critical Patch Update Advisory - July 2026", "", "Tue, 21 Jul 2026 12:30:54 -0700"))
    page = _page("<tr><td>Oracle Java SE, versions 8u491</td></tr><tr><td>MySQL Router, versions 8.4</td></tr>")
    monkeypatch.setattr(c, "get", lambda url, **k: feed if url == c.url else page)
    items = c.fetch()
    assert [i.extra["product"] for i in items] == ["JRE", "Java SE Development Kit", "MySQL Router"]
    assert len({i.external_id for i in items}) == 3, "one item per product, not one overwritten"
    assert all(i.extra["vendor"] == "Oracle" for i in items)


def test_one_unreadable_oracle_page_does_not_lose_the_rest(monkeypatch):
    c = OracleSecurityCollector()
    feed = _feed(("Advisory A", "", "Tue, 21 Jul 2026 12:30:54 -0700"),
                 ("Advisory B", "", "Tue, 21 Apr 2026 12:30:54 -0700"))

    def get(url, **k):
        if url == c.url:
            return feed
        if url.endswith("/0"):
            raise CollectorError("HTTP 503")
        return _page("<tr><td>MySQL Server, versions 8.4</td></tr>")

    monkeypatch.setattr(c, "get", get)
    assert [i.title for i in c.fetch()] == ["Advisory B: MySQL Server"]

    monkeypatch.setattr(c, "get", lambda url, **k: feed if url == c.url else (_ for _ in ()).throw(
        CollectorError("HTTP 503")))
    with pytest.raises(CollectorError):
        c.fetch()


# ------------------------------------------------------------ coverage panel

def test_the_coverage_panel_names_feeds_that_exist():
    """A typo here leaves the vendor showing as unwired, silently."""
    names = {c.name for c in rss_collectors()} | {
        "NVD CVE API", "Red Hat Security Data", "Kubernetes CVE feed", "GitHub Advisory DB"}
    assert set(VENDOR_FEEDS.values()) <= names
    for vendor in ("Cisco", "Oracle", "Palo Alto Networks", "SonicWall Inc.", "Google"):
        assert vendor in VENDOR_FEEDS
        assert vendor not in UNWIRED_NOTES


def test_beyondtrust_is_recorded_as_a_gap_not_left_blank():
    assert "Cloudflare" in UNWIRED_NOTES["BeyondTrust Corporation"]


@pytest.mark.parametrize("url", [
    "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x",
    "https://www.oracle.com/security-alerts/cpujul2026.html",
    "https://security.paloaltonetworks.com/CVE-2026-0250",
    "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2025-0004",
])
def test_the_new_vendors_advisory_links_survive_enrich(url):
    """enrich clears advisory URLs on hosts it does not recognise as vendors."""
    assert any(h in url for h in ADVISORY_HOSTS)


def test_an_oracle_feed_link_off_oracles_site_is_not_read(monkeypatch):
    """The advisory page is read from oracle.com only."""
    c = OracleSecurityCollector()
    feed = _feed(("Advisory A", "", "Tue, 21 Jul 2026 12:30:54 -0700")).replace(
        "https://www.oracle.com/security-alerts/0", "https://evil.example/0")
    asked = []
    monkeypatch.setattr(c, "get", lambda url, **k: asked.append(url) or (feed if url == c.url else ""))
    with pytest.raises(CollectorError):
        c.fetch()
    assert asked == [c.url]
