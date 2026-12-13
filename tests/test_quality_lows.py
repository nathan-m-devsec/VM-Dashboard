"""Low-severity quality fixes.

Each test pins one fix: what was wrong is in its docstring.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T = ROOT / "app" / "templates"
S = ROOT / "app" / "static"


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# ---------------------------------------------------------------- leftovers

def test_google_the_supplier_is_not_google_chrome():
    """Every Chrome release named "Google Chrome", so the Google supplier row
    matched 1,040 items in 30 days, nearly all of them browser updates."""
    from app.core.matching import alias_hits

    assert alias_hits("Google Chrome 155.0.8059.39 security fixes", ["google"]) is None
    assert alias_hits("Google Android March bulletin", ["google"]) is None
    assert alias_hits("Google Cloud breach affects customers", ["google"]) == "google"
    assert alias_hits("Google Chrome and Google Workspace hit", ["google"]) == "google"


def test_the_supply_counts_query_drops_the_same_phrases():
    src = read(ROOT / "app" / "routes" / "vendors.py")
    assert "PRODUCT_NOT_SUPPLIER" in src and "_still_names" in src


def test_advisory_url_is_indexed():
    """Intel's vendor block looked CVEs up by advisory URL: a full scan of the
    cve table, ~10s on a cold start."""
    from app.models import Cve

    assert Cve.__table__.c.advisory_url.index is True


def test_warm_up_is_on_by_default_and_off_in_tests():
    from app.config import Settings, settings

    assert Settings.model_fields["warm_caches"].default is True
    assert settings.warm_caches is False  # tests/conftest.py
    assert "EW_WARM_CACHES=" in read(ROOT / ".env.example")


def test_warm_up_never_raises(monkeypatch):
    from app.core import warmup

    def boom(_s):
        raise RuntimeError("no data")
    monkeypatch.setattr(warmup, "_steps", lambda: [("broken", boom)])
    warmup.run()  # logged, not raised


def test_exposure_table_is_fixed_layout():
    """A long host name pushed Risk (the default sort) and Assessed off the
    right edge at 1280."""
    src = read(T / "vm" / "exposure.html")
    assert 'id="tbl" style="table-layout:fixed"' in src
    assert "Crit / sev / total" not in src
    assert "Rapid7's risk score" in src


# ---------------------------------------------------------------- Chrome links

ATOM = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
 <entry>
  <id>tag:blogger.com,1999:post-1</id>
  <title>Stable Channel Update for Desktop</title>
  <link rel="replies" type="application/atom+xml" href="http://chromereleases.googleblog.com/feeds/1/comments/default"/>
  <link rel="alternate" type="text/html" href="https://chromereleases.googleblog.com/2026/11/stable.html"/>
  <updated>2026-11-20T10:00:00Z</updated>
 </entry>
</feed>"""


def test_atom_entries_link_to_the_post_not_its_comments_feed():
    """18 Chrome items linked to an http:// feed of comments."""
    from app.collectors.base import parse_rss

    (row,) = parse_rss(ATOM)
    assert row["link"] == "https://chromereleases.googleblog.com/2026/11/stable.html"


def test_a_stored_comments_feed_link_is_shown_unlinked():
    from app.routes.intel import _page_url

    assert _page_url("http://chromereleases.googleblog.com/feeds/1/comments/default") is None
    assert _page_url("https://chromereleases.googleblog.com/2026/11/stable.html").startswith("https://")
    assert _page_url(None) is None


def test_a_new_major_chrome_version_is_renamed_too():
    from app.routes.intel import CHROME_VERSION

    assert CHROME_VERSION.search("The Chrome team is delighted to announce Chrome 153.0.8010.36 (Linux)").group(1) == "153.0.8010.36"
    assert CHROME_VERSION.search("has been updated to 155.0.8059.39 for Windows").group(1) == "155.0.8059.39"


def test_existing_items_take_a_corrected_link():
    assert "link != existing.url" in read(ROOT / "app" / "jobs" / "collect.py")


# ---------------------------------------------------------------- numbers

def test_epss_reads_as_a_percentage():
    """The Analyst said 0.456 where Posture said 45.6%."""
    from app.routes.threats import EPSS_FLAT, epss_pct

    assert epss_pct(0.456) == "45.6%"
    assert epss_pct(0.0004) == "0.04%"
    assert epss_pct(0.0) == "0.0%"
    assert EPSS_FLAT == "no change"
    page = read(T / "analyst.html")
    assert "'0.000'" not in page and "toFixed(3)" not in page


def test_pages_that_parse_epss_use_the_number():
    """Parsing "45.6%" as a probability would have drawn 4560%."""
    for p in (S / "look.js", T / "vm" / "reports.html"):
        assert "nxNum(r.epss)" not in read(p) and "nxNum(x.epss)" not in read(p) and "nxNum(row.epss)" not in read(p)


def test_shared_formatters_exist_once():
    wall = read(S / "wall.js")
    for fn in ("countOf", "fmtEpss", "fmtCvss", "fmtDate", "fmtStamp"):
        assert wall.count(f"function {fn}(") == 1, fn
    for p in list(T.rglob("*.html")) + [p for p in S.glob("*.js") if p.name != "wall.js"]:
        src = read(p)
        for fn in ("countOf", "fmtEpss", "fmtCvss"):
            assert not re.search(rf"(const|let|function)\s+{fn}\b", src), f"{p.name} redeclares {fn}"


def test_cvss_is_shown_to_one_decimal():
    """CVSS "7" beside "7.8"."""
    for p, needle in ((T / "analyst.html", "fmtCvss(t.cvss)"), (T / "vm" / "sweeps.html", "fmtCvss(v.cvss)"),
                      (S / "patch_tuesday.js", "fmtCvss(r.cvss)"), (S / "tracked.js", "fmtCvss(t.cvss)")):
        assert needle in read(p), p.name


def test_ai_write_up_counts_get_separators():
    """"November's 1113 Microsoft CVEs" in the Patch Tuesday headline."""
    from app.core.patch_tuesday import group_digits

    assert group_digits("November's 1113 Microsoft CVEs") == "November's 1,113 Microsoft CVEs"
    assert group_digits("CVE-2026-11113 and KB5034441 in 2026, 12345 hosts") == \
        "CVE-2026-11113 and KB5034441 in 2026, 12,345 hosts"
    assert group_digits("version 10.0.19045 on 45.6% of 723 hosts") == "version 10.0.19045 on 45.6% of 723 hosts"
    assert group_digits(None) is None


def test_no_s_plurals_in_page_copy():
    rx = re.compile(r"\$\{num\([^{}]+?\)\} [a-z][a-z ]*?\(s\)")
    for p in T.rglob("*.html"):
        assert not rx.search(read(p)), p.name


# ---------------------------------------------------------------- dates

def test_dates_use_one_locale():
    """Pages mixed 2026-11-18, 21/11/2026 and 21 Nov."""
    tracked = read(S / "tracked.js")
    assert "toLocaleString(undefined" not in tracked and "toLocaleDateString(undefined" not in tracked
    assert "slice(0, 10))}" not in read(T / "vm" / "software.html")
    assert "String(t.review_at).slice(0, 10)" not in read(T / "analyst.html")
    for p in (T / "vm" / "exposure.html", T / "vm" / "patching.html"):
        assert "year: '2-digit'" not in read(p), p.name


def test_trend_points_sit_at_their_dates():
    src = read(S / "look.js")
    assert "const timed = ts.every(Number.isFinite)" in src
    assert "(i / (dates.length - 1)) * iw" in src  # the fallback only


# ---------------------------------------------------------------- words and layout

def test_names_read_as_names():
    from app.core.identity import display_name
    from app.routes.intake import vendor_label

    assert display_name("AzureAD\\AlexAnalyst") == "Alex Analyst"
    assert vendor_label("aws") == "AWS"
    assert vendor_label("voidtools") == "Voidtools"
    assert vendor_label("brackets.io") == "brackets.io"
    assert vendor_label("CrowdStrike, Inc.") == "CrowdStrike, Inc."
    assert "display_name(row.saved_by)" in read(ROOT / "app" / "core" / "raising.py")
    assert "display_name(r.decided_by)" in read(ROOT / "app" / "routes" / "software.py")


def test_intake_does_not_repeat_the_vendor():
    src = read(T / "intake.html")
    assert "withVendor(r.vendor, r.product)" in src
    assert "s.label || s.vendor" in src


def test_copy_has_no_raw_enum_names():
    for p in (ROOT / "app" / "jobs" / "morning.py", ROOT / "app" / "routes" / "freshness.py"):
        for line in read(p).splitlines():
            if "CONFIRMED_ABSENT" in line and ('"' in line.split("CONFIRMED_ABSENT")[0][-40:]):
                assert not re.search(r'"[^"]*CONFIRMED_ABSENT[^"]*"', line), line


def test_labels_say_whose_rating_it_is():
    src = read(T / "vm" / "sweeps.html")
    assert ">Rapid7 severity <span" in src and ">Rapid7 severity</th>" in src


def test_posture_explains_kev_and_its_chart():
    src = read(T / "vm" / "reports.html")
    assert "Known Exploited Vulnerabilities" in src
    assert "red: Rapid7 knows a working exploit" in src
    assert "/vm/exposure?q=" in src
    assert "top 10 Ninja orgs" not in src


def test_coverage_refresh_buttons_are_alike():
    src = read(T / "vm" / "coverage.html")
    head = src.split("</header>")[0]
    assert "nx-btn-primary" not in head
    assert head.count("once every 30 minutes at most") == 3


def test_supply_names_its_source_not_a_file():
    src = read(T / "supply.html")
    assert "seed/watchlist.csv" not in src
    assert "t === 1 ? 'alert'" not in src


def test_software_sentences_wrap():
    """A nowrap .vmono sentence made Software scroll sideways at 390px."""
    src = read(T / "vm" / "software.html")
    assert 'class="vmeta">${num(pkgs.total)} packages' in src
    assert 'class="vmono">This is not a clean result' not in src


def test_collection_via_label_wraps():
    rule = re.search(r"\.fx-via \{[^}]*\}", read(S / "style.css")).group(0)
    assert "nowrap" not in rule


def test_intel_tiles_say_they_are_loading():
    src = read(T / "intel.html")
    for tid in ("watching", "dropped"):
        assert re.search(rf'id="{tid}"[^>]*>\s*<div class="loading">', src), tid
