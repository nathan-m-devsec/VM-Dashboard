"""AI questions: versions, exploitability per version, and CSVs.

A lookup such as SQL Server 2016 must say which versions, not just "3
versions", must offer the server list as a file, and "are any of them
exploitable?" needs a tool behind it.

Pinned here:
  - versions come with host counts;
  - "exploitable" means CISA KEV, VulnCheck KEV, or a public exploit/malware
    kit, CISA first, and VulnCheck never called CISA;
  - critical code execution with no known exploit is reported, separately;
  - a CSV holds real hostnames and reaches only the page: the model sees its
    row count, and nothing of it is in what is sent to OpenAI.
No test here talks to OpenAI.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_ai, ask_tools, brief_facts as bf
from app.db import Base
from app.models import Asset

SQL = [("DEMO-DC-SQL-01.acme.test", "SP1"), ("DEMO-DC-SQL-02", "SP3"), ("DEMO-DC-SQL-03", "SP3"),
       ("=CMD-BOX", None)]


class FakeCache:
    def __init__(self, data):
        self.data = data

    def load(self, name):
        return ("2026-10-07T10:52:00+00:00", self.data.get(name))


def finding(vid, title, sev, exploit, hosts, cves, floor=None):
    return {"vid": vid, "cves": cves, "title": title, "severity": sev, "cvss": 9.0,
            "exploit": exploit, "hosts": {bf._short(h): h for h in hosts},
            "floor": floor or len(hosts), "oldest": 40}


@pytest.fixture
def box(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    for i, (host, ver) in enumerate(SQL, start=1):
        session.add(Asset(hostname=host, site="Datacentre", plane="product", vendor="Microsoft",
                          product="SQL Server 2016", version=ver, source_system="test",
                          ip_address=f"10.0.0.{i}",
                          os_release="Windows Server 2016", last_scanned_at=datetime(2026, 10, 6)))
    # A second NIC on SQL-02: both addresses belong in the CSV.
    session.add(Asset(hostname="DEMO-DC-SQL-02", site="Datacentre", plane="product",
                      vendor="Microsoft", product="SQL Server Management Studio", version="19",
                      source_system="test", ip_address="10.0.1.2"))
    session.add(Asset(hostname="ACMEUK-LAP-DEMO-1", site="Office", plane="corporate", vendor="Google",
                      product="Chrome", version="140", source_system="test"))
    session.commit()

    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache({
        "rapid7_assets": [{"host_name": "DEMO-DC-SQL-02", "os_name": "Windows Server 2016",
                           "critical_vulns": 40, "exploits": 3}]}), None))
    b = ask_tools.Toolbox(session=session, pack=bf.Pack(False))
    b._found = {f["vid"]: f for f in (
        finding("msft-cve-2019-1068", "Microsoft CVE-2019-1068: Microsoft SQL Server Remote "
                "Code Execution Vulnerability", "Severe", False, ["DEMO-DC-SQL-01"],
                ["CVE-2019-1068"]),
        finding("msft-cve-2026-21262", "Microsoft CVE-2026-21262: SQL Server Elevation of "
                "Privilege Vulnerability", "Critical", False, ["DEMO-DC-SQL-02", "DEMO-DC-SQL-03"],
                ["CVE-2026-21262"], floor=209),
        finding("msft-cve-2026-40370", "Microsoft SQL Server: CVE-2026-40370: SQL Server Remote "
                "Code Execution Vulnerability", "Critical", False, ["DEMO-DC-SQL-02"],
                ["CVE-2026-40370"]),
        # On a SQL host, but not about SQL Server: never counted against it.
        finding("msft-cve-2026-1111", "Microsoft Windows: CVE-2026-1111: Kernel RCE", "Critical",
                True, ["DEMO-DC-SQL-02"], ["CVE-2026-1111"]),
    )}
    b._kinds = {"demo-dc-sql-01": "server", "demo-dc-sql-02": "server", "demo-dc-sql-03": "server",
                "=cmd-box": "server", "acmeuk-lap-demo-1": "endpoint"}
    b._kev = {"CVE-2019-1068": "cisa", "CVE-2026-21262": "vulncheck"}
    yield b
    session.close()


def sent(b) -> str:
    return json.dumps(b.pack.sections, default=str)


# ------------------------------------------------------------ versions

def test_the_software_search_says_which_versions_and_how_many_hosts(box):
    assert box._version_counts("SQL Server 2016") == [
        {"version": "SP3", "hosts": 2}, {"version": "SP1", "hosts": 1},
        {"version": "not recorded", "hosts": 1}]


def test_a_product_is_found_from_the_words_the_reader_uses(box):
    assert set(box._installed("sql 2016")) == {"demo-dc-sql-01", "demo-dc-sql-02", "demo-dc-sql-03",
                                                "=cmd-box"}
    assert box._installed("sql 2019") == {}


def test_finding_titles_are_matched_on_the_product_family_not_its_year():
    assert ask_tools.Toolbox._family_words(["SQL Server 2016"], None) == [["sql", "server"]]
    assert ask_tools.Toolbox._family_words(["JRE"], "java se") == [["java", "se"]]


# ------------------------------------------------------------ exploitable per version

def test_exposure_lists_versions_and_what_is_exploitable_on_each(box):
    box.run("software_exposure", {"product": "SQL Server 2016"})
    versions = {v["version"]: v for v in box.pack.sections["product_versions"]["items"]}
    assert versions["SP1"]["exploitable"] == ["CVE-2019-1068 (CISA KEV) on 1"]
    assert versions["SP3"]["exploitable"] == ["CVE-2026-21262 (VulnCheck KEV (not on CISA's list)) on 2"]
    assert versions["SP3"]["critical_code_execution_no_known_exploit"] == 1
    assert versions["SP3"]["finding_host_counts_are_floors"] is True, "a capped host list is a floor"
    # The inventory count is exact, and must not share a flag that says otherwise.
    assert "count_is_a_floor" not in versions["SP3"] and versions["SP3"]["hosts"] == 2
    # The Windows kernel finding on a SQL host is not a SQL Server finding.
    assert versions["SP3"]["open_findings"] == 2


def test_cisa_comes_first_and_vulncheck_is_never_called_cisa(box):
    box.run("software_exposure", {"product": "SQL Server 2016"})
    expl = box.pack.sections["product_exploitable"]["items"]
    assert [x["exploited_list"] for x in expl] == ["CISA KEV", "VulnCheck KEV (not on CISA's list)"]
    assert expl[1]["hosts_by_version"] == {"SP3": 2}


def test_critical_code_execution_without_an_exploit_is_reported_but_not_exploitable(box):
    box.run("software_exposure", {"product": "SQL Server 2016"})
    rce = box.pack.sections["product_rce_no_known_exploit"]["items"]
    assert [r["cves"] for r in rce] == [["CVE-2026-40370"]]
    expl_cves = [x["cves"] for x in box.pack.sections["product_exploitable"]["items"]]
    assert ["CVE-2026-40370"] not in expl_cves


def test_exposure_sends_no_hostnames(box):
    box.run("software_exposure", {"product": "SQL Server 2016"})
    assert "sql-01" not in sent(box).lower() and "cmd-box" not in sent(box).lower()


def test_nothing_installed_is_said_plainly(box):
    assert "No installed product" in box.run("software_exposure", {"product": "oracle db"})["note"]


# ------------------------------------------------------------ CSV

def _rows(x):
    return list(csv.DictReader(io.StringIO(x["csv"])))


def test_a_software_csv_has_real_names_and_the_model_sees_only_its_size(box):
    box.run("export_csv", {"kind": "software", "text": "sql server 2016", "scope": "server"})
    (x,) = box.exports
    rows = _rows(x)
    assert x["rows"] == len(rows) == 4
    assert {r["hostname"] for r in rows} >= {"DEMO-DC-SQL-01.acme.test", "DEMO-DC-SQL-02"}
    sql02 = next(r for r in rows if r["hostname"] == "DEMO-DC-SQL-02")
    assert sql02["version"] == "SP3" and sql02["product_critical_findings"] == "2"
    assert sql02["product_exploited_list_cves"] == "CVE-2026-21262 (VulnCheck KEV (not on CISA's list))"
    assert sql02["host_critical_findings_all"] == "40"
    assert sql02["ip_address"] == "10.0.0.2; 10.0.1.2", "every address the host has"
    assert "10.0.0." not in sent(box), "the model must never see an address either"
    item = box.pack.sections["csv_export"]["items"][0]
    assert item["rows"] == 4 and item["file"].startswith("software-sql-server-2016-servers-")
    assert "sql-0" not in sent(box).lower(), "the model must never see the hostnames"


def test_a_cell_that_excel_would_run_as_a_formula_is_defused(box):
    box.run("export_csv", {"kind": "software", "text": "sql server 2016"})
    names = {r["hostname"] for r in _rows(box.exports[0])}
    assert "'=CMD-BOX" in names and "=CMD-BOX" not in names


def test_a_software_csv_can_be_cut_to_one_version(box):
    """A follow-up such as "export just the SP1 ones"."""
    box.run("export_csv", {"kind": "software", "text": "sql server 2016", "version": "sp1"})
    assert [r["version"] for r in _rows(box.exports[0])] == ["SP1"]
    assert box.exports[0]["filename"].startswith("software-sql-server-2016-sp1-")


def test_exposure_gives_host_handles_per_version_for_follow_ups(box):
    box.run("software_exposure", {"product": "SQL Server 2016"})
    sp3 = next(v for v in box.pack.sections["product_versions"]["items"] if v["version"] == "SP3")
    assert sp3["hosts_sample"] == ["HOST-1", "HOST-2"] and sp3["hosts_sample_is_all"] is True
    assert {box.pack.hosts.real[t] for t in sp3["hosts_sample"]} == {"DEMO-DC-SQL-02", "DEMO-DC-SQL-03"}


def test_scope_filters_the_rows(box):
    box.run("export_csv", {"kind": "software", "text": "chrome", "scope": "server"})
    assert not box.exports
    box.run("export_csv", {"kind": "software", "text": "chrome", "scope": "endpoint"})
    assert [r["hostname"] for r in _rows(box.exports[0])] == ["ACMEUK-LAP-DEMO-1"]


def test_a_cve_csv_says_when_the_sweep_could_not_list_every_host(box):
    box.run("export_csv", {"kind": "cve", "text": "hosts with CVE-2026-21262 please"})
    (x,) = box.exports
    assert x["rows"] == 2 and "207 more" in x["note"] and "Live mode" in x["note"]


def test_unknown_kind_and_empty_results_are_answered_not_raised(box):
    assert "Unknown export kind" in box.run("export_csv", {"kind": "pdf", "text": "x y"})["note"]
    assert "Nothing to export" in box.run("export_csv", {"kind": "findings", "text": "zzzz"})["note"]


# ------------------------------------------------------------ through the loop

def test_the_csv_reaches_the_page_and_never_openai(monkeypatch, box):
    monkeypatch.setattr(ask_tools, "Toolbox", lambda session, pack: (setattr(box, "pack", pack), box)[1])
    bodies, script = [], [
        {"output": [{"type": "function_call", "call_id": "c1", "name": "export_csv",
                     "arguments": json.dumps({"kind": "software", "text": "sql server 2016"})}]},
        {"output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(
            {"headline": "The CSV is ready: 4 rows.", "data_note": "",
             "items": [{"title": "CSV", "text": "4 SQL Server 2016 hosts.", "refs": ["E1"]}]})}]}]},
    ]

    def post(body, endpoint="chat/completions"):
        bodies.append(json.loads(json.dumps(body, default=str)))
        return script.pop(0)

    monkeypatch.setattr(ask_ai, "post", post)
    monkeypatch.setattr(ask_tools, "scrub_question", lambda q, b: q)
    ask_ai._memo.clear()
    r = ask_ai.ask(None, "CSV of our SQL Server 2016 servers")
    ask_ai._memo.clear()
    assert r["ok"] and r["exports"][0]["rows"] == 4 and not r["headline_unverified"]
    assert "DEMO-DC-SQL-02" in r["exports"][0]["csv"]
    everything_sent = json.dumps(bodies).lower()
    assert "demo-dc-sql" not in everything_sent and "hostname,type" not in everything_sent


def test_the_rules_define_exploitable_and_forbid_an_invented_csv():
    assert "VulnCheck KEV is not CISA KEV" in ask_ai.SYSTEM
    assert "Never claim a CSV exists unless export_csv returned one" in ask_ai.SYSTEM
