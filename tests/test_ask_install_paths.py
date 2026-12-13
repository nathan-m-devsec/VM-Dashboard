"""AI questions: software bundled inside other software.

A third-party Java check can find a monitoring agent's own Java on its
collectors, Java in Docker layers and Solr inside ColdFusion, all from the
file paths Rapid7 reports, none from the inventory's product names. The chat
had no way to see those paths.

Paths carry client and project names (Jenkins workspaces, client folders) and
people's user names. Client data stays out of OpenAI, and
hostnames go as HOST-n, so pinned here:
  - the path match runs on the board; the model gets HOST-n, the host type,
    labels from a fixed list and Java versions (digits), never a path;
  - copies (recycle bin, Downloads, backups, package caches) are marked;
  - "no match" is never put as "not installed";
  - the CSV carries the paths and real names and reaches only the page.
No test here talks to OpenAI.
"""
from __future__ import annotations

import csv
import io
import json
import types
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_ai, ask_tools, brief_facts as bf
from app.db import Base
from app.models import Asset

CLIENT = "DemoCustomer"          # stands in for a client name inside a path
LM_WIN = r"C:\Program Files\LogicMonitor\Agent\lib\log4j-core-2.25.3.jar"
LM_LINUX = "/usr/local/logicmonitor/agent/jre/lib/jrt-fs.jar"
JENKINS = fr"D:\Program Files\Jenkins\workspace\{CLIENT} Billing\jdk-17.0.12+7\lib\jrt-fs.jar"
TRASH = "/Users/jsmith/.Trash/kafka_2.13-4.0.0/libs/log4j-core-2.24.3.jar"
ARM = "/Users/jsmith/.vscode/extensions/redhat.java-1.58.0-darwin-arm64/jre/25.0.4.1-macosx-aarch64/lib/jrt-fs.jar"
DOCKER = "/mnt/DATA-DRIVE/docker-data/docker/overlay2/0855b5/diff/opt/java/openjdk/lib/jrt-fs.jar"


class FakeCache:
    def __init__(self, data):
        self.data = data

    def load(self, name):
        return ("2026-11-19T08:30:00+00:00", self.data.get(name))


def vuln(vid, title, cves, devices):
    return {"vid": vid, "title": title, "cve": cves,
            "devices": [{"host": h, "age_days": 3, "path": p} for h, p in devices]}


DATA = {
    "rapid7_fresh_eu": {"vulns": [
        vuln("apache-log4j-core-cve-2025-1", "Apache Log4j Core: CVE-2025-1", ["CVE-2025-1"],
             [("DEMO-DOWNLOAD-01.acme.test", LM_WIN), ("DEMO-MONITOR-02", LM_WIN.replace("Agent", "Agent"))]),
        vuln("jre-vuln-cve-2026-114938", "Java4Shell", ["CVE-2026-114938"],
             [("DEMO-MONITOR-02", LM_LINUX), ("AWS-BUILD-01", JENKINS), ("ACMEUK-LAP-DEMO-9", ARM),
              ("CSP-USR-DEMOCLIENT-01", DOCKER)]),
        vuln("apache-log4j-core-cve-2025-2", "Apache Log4j Core: CVE-2025-2", ["CVE-2025-2"],
             [("ACMEUK-LAP-DEMO-9", TRASH), ("US-ONLY-01", "/opt/logicmonitor/agent/jre/lib/jrt-fs.jar")]),
    ]},
    "rapid7_aged_eu": {"vulns": [
        # The same file under the same check again: listed once.
        vuln("apache-log4j-core-cve-2025-1", "Apache Log4j Core: CVE-2025-1", ["CVE-2025-1"],
             [("DEMO-DOWNLOAD-01", LM_WIN)]),
    ]},
    "out_of_region": ["US-ONLY-01"],
}
REAL = ["DEMO-DOWNLOAD-01", "DEMO-MONITOR-02", "AWS-BUILD-01", "ACMEUK-LAP-DEMO-9", "CSP-USR-DEMOCLIENT-01", "US-ONLY-01"]


@pytest.fixture
def box(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    session.add(Asset(hostname="DEMO-DOWNLOAD-01.acme.test", site=f"{CLIENT} DC", plane="product",
                      vendor="LogicMonitor", product="LogicMonitor Collector", version="1",
                      source_system="test", ip_address="10.9.9.9", os_release="Windows Server 2019",
                      last_scanned_at=datetime(2026, 11, 18)))
    session.commit()
    scope = types.SimpleNamespace(OUT_OF_REGION_KEY="out_of_region")
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache(DATA), scope))
    b = ask_tools.Toolbox(session=session, pack=bf.Pack(False))
    b._kinds = {"demo-download-01": "server", "demo-monitor-02": "server", "aws-build-01": "server",
                "acmeuk-lap-demo-9": "endpoint", "csp-usr-democlient-01": "server"}
    yield b
    session.close()


def sent(b, result=None) -> str:
    return json.dumps([b.pack.sections, result, b.log], default=str)


def items(b):
    return {bf._short(b.pack.hosts.real[i["host"]]).upper(): i
            for i in b.pack.sections["install_paths"]["items"]}


# ------------------------------------------------------------ what the model gets

def test_hosts_running_a_bundling_app_are_found_from_paths(box):
    box.run("search_install_paths", {"text": "logicmonitor"})
    sec = box.pack.sections["install_paths"]
    assert sec["hosts_matching"] == 2 and sec["servers"] == 2
    got = items(box)
    assert set(got) == {"DEMO-DOWNLOAD-01", "DEMO-MONITOR-02"}
    assert got["DEMO-DOWNLOAD-01"]["files"] == 1, "the same file under one check counts once"
    assert got["DEMO-MONITOR-02"]["java_runtimes"] == ["version not in path"]


def test_no_path_client_name_or_real_hostname_reaches_the_model(box):
    for text in ("logicmonitor", "jenkins", "jrt-fs", ".jar"):
        result = box.run("search_install_paths", {"text": text})
        out = sent(box, result).lower()
        for leak in [CLIENT.lower(), "program files", "billing", "jsmith", "/usr/local", "overlay2/0855",
                     "10.9.9.9"] + [h.lower() for h in REAL]:
            assert leak not in out, f"{leak!r} reached the model searching {text!r}"
    assert "HOST-" in sent(box)


def test_java_versions_are_read_off_the_path_as_digits_only(box):
    box.run("search_install_paths", {"text": "jrt-fs", "java_only": True})
    got = items(box)
    assert got["AWS-BUILD-01"]["java_runtimes"] == ["17.0.12"]
    assert got["ACMEUK-LAP-DEMO-9"]["java_runtimes"] == ["25.0.4.1"]
    assert got["CSP-USR-DEMOCLIENT-01"]["java_runtimes"] == ["version not in path"]
    assert box.pack.sections["install_paths"]["java_runtime_versions"]["17.0.12"] == 1


def test_where_a_file_sits_is_labelled_and_copies_are_marked(box):
    box.run("search_install_paths", {"text": ".jar"})
    got = items(box)
    assert "Arm build (AVX-512 flaws cannot apply)" in got["ACMEUK-LAP-DEMO-9"]["where"]
    assert "recycle bin or trash" in got["ACMEUK-LAP-DEMO-9"]["where"]
    assert got["ACMEUK-LAP-DEMO-9"]["probably_a_copy_not_running"] is False, "the Arm JRE is not a copy"
    assert got["AWS-BUILD-01"]["where"] == ["build workspace"]
    assert got["CSP-USR-DEMOCLIENT-01"]["where"] == ["container image layer"]
    box2_items = [i for i in box.pack.sections["install_paths"]["items"]]
    assert box2_items[-1]["probably_a_copy_not_running"] is False


def test_a_host_with_only_a_copy_is_marked_and_listed_last(box):
    box.run("search_install_paths", {"text": "kafka"})
    (only,) = box.pack.sections["install_paths"]["items"]
    assert only["probably_a_copy_not_running"] is True
    assert box.pack.sections["install_paths"]["hosts_with_only_copies"] == 1


def test_java_only_drops_non_runtime_files(box):
    box.run("search_install_paths", {"text": "logicmonitor", "java_only": True})
    assert set(items(box)) == {"DEMO-MONITOR-02"}


def test_hosts_outside_the_uk_and_dk_are_left_out(box):
    box.run("search_install_paths", {"text": "/opt/logicmonitor"})
    assert box.pack.sections["install_paths"]["hosts_matching"] == 0


def test_no_match_is_never_put_as_not_installed(box):
    box.run("search_install_paths", {"text": "pingfederate"})
    sec = box.pack.sections["install_paths"]
    assert sec["hosts_matching"] == 0 and "not proof the software is absent" in sec["about"]


def test_a_too_short_search_is_refused(box):
    assert "too short" in box.run("search_install_paths", {"text": "jr"})["note"]


# ------------------------------------------------------------ CSV

def test_the_paths_csv_has_real_names_and_paths_and_the_model_sees_its_size(box):
    result = box.run("export_csv", {"kind": "paths", "text": "logicmonitor"})
    (x,) = box.exports
    rows = list(csv.DictReader(io.StringIO(x["csv"])))
    assert {r["hostname"] for r in rows} == {"DEMO-DOWNLOAD-01.acme.test", "DEMO-MONITOR-02"}
    lm = next(r for r in rows if r["hostname"] == "DEMO-DOWNLOAD-01.acme.test")
    assert LM_WIN in lm["paths"] and lm["ip_address"] == "10.9.9.9"
    assert "program files" not in sent(box, result).lower() and "tc-acme" not in sent(box, result).lower()


def test_the_paths_csv_respects_scope(box):
    box.run("export_csv", {"kind": "paths", "text": ".jar", "scope": "endpoint"})
    assert [r["hostname"] for r in csv.DictReader(io.StringIO(box.exports[0]["csv"]))] == ["ACMEUK-LAP-DEMO-9"]


# ------------------------------------------------------------ through the loop

def test_paths_never_reach_openai_through_the_loop(monkeypatch, box):
    monkeypatch.setattr(ask_tools, "Toolbox", lambda session, pack: (setattr(box, "pack", pack), box)[1])
    bodies, script = [], [
        {"output": [{"type": "function_call", "call_id": "c1", "name": "search_install_paths",
                     "arguments": json.dumps({"text": "jrt-fs"})},
                    {"type": "function_call", "call_id": "c2", "name": "export_csv",
                     "arguments": json.dumps({"kind": "paths", "text": "jrt-fs"})}]},
        {"output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(
            {"headline": "Java runtime files sit under 4 hosts' install folders.", "data_note": "",
             "items": [{"title": "Hosts", "text": "4 hosts.", "refs": ["P1", "E1"]}]})}]}]},
    ]

    def post(body, endpoint="chat/completions"):
        bodies.append(json.loads(json.dumps(body, default=str)))
        return script.pop(0)

    monkeypatch.setattr(ask_ai, "post", post)
    monkeypatch.setattr(ask_tools, "scrub_question", lambda q, b: q)
    ask_ai._memo.clear()
    r = ask_ai.ask(None, "Which hosts carry a bundled Java runtime?")
    ask_ai._memo.clear()
    assert r["ok"] and JENKINS in r["exports"][0]["csv"]
    everything_sent = json.dumps(bodies).lower()
    for leak in [CLIENT.lower(), "program files", "jsmith", "overlay2/0855"] + [h.lower() for h in REAL]:
        assert leak not in everything_sent, leak


def test_the_rules_send_bundled_software_to_the_path_search():
    assert "search_install_paths" in ask_ai.SYSTEM
    assert "never proof of absence" in ask_ai.SYSTEM
    assert any(t["name"] == "search_install_paths" for t in ask_ai.TOOLS)
