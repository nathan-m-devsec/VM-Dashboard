"""Reports -> Patch Tuesday. See app/core/patch_tuesday.py."""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core import patch_tuesday as pt
from app.db import Base
from app.models import Asset, Item, KevEntry, PatchTuesdayMonth, PatchTuesdayProgress, Source

RELEASED = "2026-11-10T08:00:00"


def _vuln(cve, title, *, cna="Microsoft", tag="Windows Kernel", impact="Elevation of Privilege",
          severity="Important", cvss=7.8, exploited=False, disclosed=False, likely=False,
          products=("1",), kb="5068861", revisions=None):
    flags = (f"Publicly Disclosed:{'Yes' if disclosed else 'No'};Exploited:{'Yes' if exploited else 'No'};"
             f"Latest Software Release:{'Exploitation More Likely' if likely else 'Exploitation Less Likely'}")
    return {
        "CVE": cve, "Title": {"Value": title},
        "Notes": [{"Type": 7, "Value": tag}, {"Type": 8, "Value": cna}],
        "ProductStatuses": [{"Type": 3, "ProductID": list(products)}],
        "Threats": [{"Type": 0, "Description": {"Value": impact}, "ProductID": list(products)},
                    {"Type": 3, "Description": {"Value": severity}, "ProductID": list(products)},
                    {"Type": 1, "Description": {"Value": flags}}],
        "CVSSScoreSets": [{"BaseScore": cvss, "ProductID": list(products)}],
        "Remediations": [{"Type": 2, "Description": {"Value": kb}, "ProductID": list(products)}],
        "RevisionHistory": revisions or [{"Number": "1.0", "Date": RELEASED,
                                          "Description": {"Value": "<p>Information published.</p>"}}],
    }


def _document():
    return {
        "DocumentTracking": {"InitialReleaseDate": RELEASED, "CurrentReleaseDate": "2026-11-14T01:00:00"},
        "ProductTree": {"FullProductName": [
            {"ProductID": "1", "Value": "Windows Server 2022 (Server Core installation)"},
            {"ProductID": "2", "Value": "Microsoft Office LTSC 2021 for 64-bit editions"},
            {"ProductID": "3", "Value": "Microsoft SharePoint Server 2019"}]},
        "Vulnerability": [
            _vuln("CVE-2026-0001", "Windows Kernel Elevation of Privilege Vulnerability", severity="Critical",
                  likely=True),
            _vuln("CVE-2026-0002", "Microsoft Outlook Spoofing Vulnerability", tag="Microsoft Office Outlook",
                  impact="Spoofing", severity="Moderate", cvss=6.5, exploited=True, products=("2",), kb="Release Notes"),
            _vuln("CVE-2026-0003", "SharePoint Remote Code Execution Vulnerability",
                  tag="Microsoft Office SharePoint", impact="Remote Code Execution", cvss=8.8, disclosed=True,
                  products=("3",)),
            _vuln("CVE-2026-0004", "OneNote Remote Code Execution Vulnerability", tag="Microsoft Office OneNote",
                  impact="Remote Code Execution", products=("2",),
                  revisions=[{"Number": "1.0", "Date": "2026-11-11T12:00:00", "Description": {"Value": "Published"}},
                             {"Number": "2.0", "Date": "2026-11-13T08:00:00",
                              "Description": {"Value": "<p>Added Microsoft Office to the Security Updates table.</p>"}},
                             {"Number": "3.0", "Date": "2026-11-14T08:00:00",
                              "Description": {"Value": "<p>Updated an acknowledgement. This is an informational change only.</p>"}}]),
            _vuln("CVE-2026-9001", "Chromium: use after free", cna="Chrome", tag="Microsoft Edge (Chromium-based)"),
            _vuln("CVE-2026-9002", "xen-netback: UAF", cna="Linux", tag="Mariner"),
        ],
    }


ZDI = """<?xml version="1.0"?><rss xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
<item><title>The November 2026 Security Update Review</title><link>https://www.thezdi.com/blog/nov</link>
<pubDate>Tue, 10 Nov 2026 19:02:41 +0000</pubDate>
<content:encoded><![CDATA[<p>Adobe Patches for November 2026 Adobe fixed things.</p>
<p>Microsoft Patches for November 2026 This is the one bug under active attack this month, in Outlook.</p>]]></content:encoded></item>
<item><title>Pwn2Own results</title><link>https://www.thezdi.com/blog/p2o</link></item>
</channel></rss>"""


class Http(pt._Http):
    def __init__(self, documents=None):
        self.documents = documents or {"2026-Nov": _document()}
        self.asked = []

    def get(self, url, params=None, headers=None, expect="json"):
        self.asked.append(url)
        if url == pt.UPDATES:
            return {"value": [{"ID": i, "InitialReleaseDate": RELEASED, "CurrentReleaseDate": "2026-11-14T01:00:00Z",
                               "CvrfUrl": f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{i}"}
                              for i in self.documents] + [{"ID": "2026-Jul", "InitialReleaseDate": "2026-07-14T07:00:00Z"}]}
        if url == pt.ZDI_FEED:
            return ZDI
        return self.documents[url.rsplit("/", 1)[1]]


@pytest.fixture
def session(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'p.db'}")
    Base.metadata.create_all(engine)
    sweep = ({"CVE-2026-0001": {"acme-lt-demo-1", "demoapp-web-1", "prod-db-1"}, "CVE-2026-0002": {"acme-lt-demo-1", "demoapp-web-1"}},
             datetime(2026, 11, 15, 7), {"acme-lt-demo-1": "ACME-LT-DEMO-1.acme.test", "demoapp-web-1": "DEMOAPP-WEB-1", "prod-db-1": "PROD-DB-1"})
    monkeypatch.setattr(pt, "_sweep_hosts", lambda: sweep)
    monkeypatch.setattr(pt, "_kinds", lambda: {"acme-lt-demo-1": "endpoint", "demoapp-web-1": "server", "prod-db-1": "server"})
    with Session(engine) as s:
        s.add(Source(id=1, name="BleepingComputer", lane="general_news", kind="rss", url="https://b"))
        s.add(Item(source_id=1, external_id="b1", content_hash="b1", url="https://bleeping/nov",
                   title="Microsoft November 2026 Patch Tuesday fixes 1,235 flaws, Outlook zero-day",
                   summary="Today is Microsoft's November 2026 Patch Tuesday.", published_at=datetime(2026, 11, 10, 19)))
        s.add(Asset(hostname="ACME-LT-DEMO-1.acme.test", site="s", plane="corporate", vendor="v", product="p", source_system="rapid7"))
        s.add(Asset(hostname="PROD-DB-1", site="s", plane="product", vendor="v", product="p", source_system="rapid7"))
        s.add(KevEntry(cve_id="CVE-2026-0002", source="cisa"))
        s.commit()
        yield s


def test_parse_counts_microsofts_own_cves_and_files_the_rest_apart():
    d = pt.parse_document(_document())
    assert [r["cve"] for r in d["rows"]] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"]
    t = d["totals"]
    assert (t["cves"], t["critical"], t["exploited"], t["disclosed"], t["likely"]) == (4, 1, 1, 1, 1)
    assert t["by_impact"]["Remote Code Execution"] == 2
    assert d["other"] == {"Chromium (fixed in Edge)": 1, "Linux": 1}
    rows = {r["cve"]: r for r in d["rows"]}
    assert rows["CVE-2026-0001"]["products"] == ["Windows Server 2022"]
    assert rows["CVE-2026-0001"]["kbs"] == ["KB5068861"] and rows["CVE-2026-0002"]["kbs"] == []
    assert rows["CVE-2026-0002"]["products"] == ["Microsoft Office LTSC 2021"]
    # SharePoint is tagged "Microsoft Office SharePoint" but is its own family.
    assert [rows[c]["family"] for c in sorted(rows)] == ["windows", "office", "sharepoint", "office"]
    assert [x["cve"] for x in d["late"]] == ["CVE-2026-0004"]
    assert [x["text"] for x in d["revisions"]] == ["Added Microsoft Office to the Security Updates table."]


def test_family_falls_back_to_product_names():
    assert pt.family_of(None, ["Microsoft Exchange Server 2019 Cumulative Update 14"]) == "exchange"
    assert pt.family_of("Role: DNS Server", []) == "windows"
    assert pt.family_of("Xbox", ["Xbox Gaming Services"]) == "other"


def test_run_builds_the_month_with_hosts_articles_and_progress(session):
    http = Http()
    out = pt.run(session, http=http, use_ai=False, now=datetime(2026, 11, 15, 8))
    assert out["read"] == ["2026-Nov"] and out["months"] == 1 and not out["problems"]
    m = session.get(PatchTuesdayMonth, "2026-Nov")
    assert m.exposure["hosts"] == 3 and m.exposure["by_kind"] == {"endpoint": 1, "server": 2}
    assert m.exposure["by_cve"]["CVE-2026-0001"]["r7"] == 3
    assert m.exposure["families"] == {"windows": 3, "office": 2}
    # DemoApp by hostname pattern, Workplace IT by plane (the default raising matrix).
    assert m.exposure["areas"]["CVE-2026-0002"] == {"workplace-it": 1, "demoapp": 1}
    sources = [a["source"] for a in m.articles]
    assert sources == ["Zero Day Initiative", "BleepingComputer"]
    assert m.articles[0]["text"].startswith("Microsoft Patches for November 2026")   # Adobe's part left out
    p = session.execute(select(PatchTuesdayProgress)).scalars().all()
    assert [(r.month, r.day.isoformat(), r.open_hosts) for r in p] == [("2026-Nov", "2026-11-15", 3)]
    # July is before START: never read.
    assert not any("2026-Jul" in u for u in http.asked)


def test_a_built_month_is_not_read_again_unless_revised_or_forced(session):
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))
    http = Http()
    assert pt.run(session, http=http, use_ai=False, now=datetime(2026, 11, 16, 8))["read"] == []
    assert pt.run(session, http=Http(), use_ai=False, force=True, now=datetime(2026, 11, 16, 8))["read"] == ["2026-Nov"]
    # Two days recorded, one row each.
    assert session.query(PatchTuesdayProgress).count() == 2


def test_detail_has_the_zero_days_with_who_to_raise_to(session):
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))
    d = pt.detail(session, "2026-Nov")
    z = {x["cve"]: x for x in d["zero_days"]}
    assert list(z) == ["CVE-2026-0002", "CVE-2026-0003"]            # exploited first
    outlook = z["CVE-2026-0002"]
    assert outlook["kev"]["source"] == "cisa" and outlook["hosts"] == 2
    assert outlook["level"] == "Zero-day / big issue"
    owners = {a["name"]: a["owner"] for a in outlook["areas"]}
    assert owners == {"Workplace IT": "Raise a ticket or Service Desk Lead or Endpoint On-Call", "DemoApp": "Application Owner or Application On-Call"}
    assert d["rules"][0]["cve"] == "CVE-2026-0002"
    assert "Microsoft says it is exploited" in d["rules"][0]["why"]
    assert d["families"][0]["key"] == "windows" and d["families"][0]["hosts"] == 3
    assert d["progress"]["series"][0]["since"] == 5
    assert d["ai"] is None and d["ai_note"]
    with pytest.raises(pt.PatchTuesdayError):
        pt.detail(session, "2026-Dec")


def test_a_zero_days_server_count_is_manageengines_own_answer_when_it_has_one(session, monkeypatch):
    """Outlook's fix is Click-to-Run, listed without a KB, so the month's KB
    match has nothing; ManageEngine's CVE lookup knows the patch."""
    from app.core import server_patch

    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))
    assert all(z["servers_missing"] is None for z in pt.detail(session, "2026-Nov")["zero_days"])
    monkeypatch.setattr(server_patch, "for_cves", lambda cves, live=False: {"by_cve": {
        "CVE-2026-0002": {"known": True, "servers": 7}, "CVE-2026-0003": {"known": False, "servers": 0}}})
    z = {x["cve"]: x for x in pt.detail(session, "2026-Nov")["zero_days"]}
    assert z["CVE-2026-0002"]["servers_missing"] == 7 and z["CVE-2026-0003"]["servers_missing"] is None


def test_checkpoints_take_the_first_reading_on_or_after_the_day(session):
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 11, 8))     # day 1: counts as day 0
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))     # day 5: neither
    cps = {c["day"]: c for c in pt.detail(session, "2026-Nov")["progress"]["checkpoints"]}
    assert cps[0]["recorded"] == "2026-11-11" and cps[7]["open_hosts"] is None


def test_the_write_up_keeps_only_quoted_points_and_listed_cves(session, monkeypatch):
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))
    m = session.get(PatchTuesdayMonth, "2026-Nov")
    reply = {"headline": "One Outlook zero-day, open on two of our hosts.",
             "points": [{"text": "Outlook is under attack.", "article": 1,
                         "quote": "This is the one bug under active attack this month"},
                        {"text": "Made up.", "article": 1, "quote": "Nothing like this is in the article at all."},
                        {"text": "Wrong article.", "article": 9, "quote": "This is the one bug under active attack"}],
             "priorities": [{"cve": "CVE-2026-0002", "why": "Exploited and on CISA KEV."},
                            {"cve": "CVE-2099-0001", "why": "Not a candidate."},
                            {"cve": "cve-2026-0001", "why": "Critical, on all three hosts."}]}
    sent = {}

    def fake(message):
        sent["m"] = message
        return reply

    monkeypatch.setattr(pt, "_respond", fake)
    out = pt.write_ai(m, pt._kev(session, [r["cve"] for r in m.data["rows"]]))
    assert [p["text"] for p in out["points"]] == ["Outlook is under attack."]
    assert [p["cve"] for p in out["priorities"]] == ["CVE-2026-0002", "CVE-2026-0001"]
    # Counts and CVE facts go out; host names never do.
    assert "our hosts still open: 2" in sent["m"]
    assert "acme-lt" not in sent["m"].lower() and "demoapp-web" not in sent["m"].lower()


def test_the_ai_is_asked_again_only_when_its_facts_change(session, monkeypatch):
    calls = []
    monkeypatch.setattr(pt, "_respond", lambda message: calls.append(1) or {
        "headline": "h", "points": [], "priorities": [{"cve": "CVE-2026-0002", "why": "Exploited."}]})
    monkeypatch.setattr("app.core.brief_ai.configured", lambda: True)
    monkeypatch.setattr(pt.settings, "ai_patch_tuesday", True)
    first = pt.run(session, http=Http(), now=datetime(2026, 11, 15, 8))
    assert first["ai"]["written"] == 1
    again = pt.run(session, http=Http(), now=datetime(2026, 11, 16, 8))
    assert again["ai"] == {"written": 0, "unchanged": 1, "failed": 0} and len(calls) == 1


def test_one_unreadable_month_does_not_stop_the_others(session):
    class Broken(Http):
        def get(self, url, params=None, headers=None, expect="json"):
            if url.endswith("2026-Oct"):
                raise RuntimeError("HTTP 500")
            return super().get(url, params, headers, expect)

    docs = {"2026-Oct": _document(), "2026-Nov": _document()}
    out = pt.run(session, http=Broken(docs), use_ai=False, now=datetime(2026, 11, 15, 8))
    assert out["read"] == ["2026-Nov"] and out["problems"][0].startswith("2026-Oct")


def test_page_tab_and_api(session, monkeypatch):
    from app.main import app

    with TestClient(app) as c:
        html = c.get("/patch-tuesday").text
        assert 'id="rp-pt"' in html and "/static/patch_tuesday.js?v=" in html
        assert c.get("/api/pt-report").status_code == 200
        assert c.get("/api/pt-report/nonsense").status_code == 400
        assert c.get("/api/pt-report/1999-Jan").status_code == 404


def test_sources_are_named_not_numbered():
    arts = [{"source": "Zero Day Initiative"}, {"source": "BleepingComputer"}]
    assert pt.name_articles("zero-click according to Article 1, per article 2.", arts) == \
        "zero-click according to ZDI, per BleepingComputer."
    assert pt.name_articles("Article 7 says so", arts) == "Article 7 says so"     # no such article: left
    assert pt.name_articles("Particles 1", arts) == "Particles 1"


def test_stored_write_ups_are_named_on_read(session):
    pt.run(session, http=Http(), use_ai=False, now=datetime(2026, 11, 15, 8))
    m = session.get(PatchTuesdayMonth, "2026-Nov")
    m.ai = {"headline": "h", "points": [], "model": "x", "at": "2026-11-15T08:00:00", "articles": 2,
            "priorities": [{"cve": "CVE-2026-0001", "why": "Zero-click according to Article 1."}]}
    session.commit()
    assert pt.detail(session, "2026-Nov")["ai"]["priorities"][0]["why"] == "Zero-click according to ZDI."
