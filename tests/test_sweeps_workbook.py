"""Sweeps' "Export…" in the Solutions view: the summary CSV, or
an Excel workbook with one sheet per fix listing its hosts, IPs, type and OS.

The workbook is written in the browser by a small writer in vm.js (xlsxBlob,
no library). These tests run that writer under node and read the file back
with the standard library: a valid zip, well-formed XML, Excel's sheet-name
rules, links between sheets, and no cell that Excel could run as a formula."""
from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from fastapi.testclient import TestClient

from app.main import app

ROOT = Path(__file__).resolve().parents[1]
VM_JS = (ROOT / "app/static/vm.js").read_text(encoding="utf-8")
SWEEPS = (ROOT / "app/templates/vm/sweeps.html").read_text(encoding="utf-8")
NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def _between(src: str, start: str, end: str) -> str:
    return src[src.index(start):src.index(end)]


def _run(tmp_path, body: str) -> str:
    code = (_between(VM_JS, "const XLSX_STYLE", "function downloadBlob")
            + _between(SWEEPS, "function fixSheetName", "const KIND_WORD") + body)
    f = tmp_path / "run.js"
    f.write_text(code, encoding="utf-8")
    done = subprocess.run([NODE, str(f)], capture_output=True, text=True, cwd=tmp_path)
    assert done.returncode == 0, done.stderr[:800]
    return done.stdout


HOSTILE = ["=cmd|' /C calc'!A0", "+SUM(1,2)", "<b>&amp;</b>", "bad\x01char", "@risk"]


@needs_node
def test_the_workbook_is_a_valid_xlsx_with_links_and_no_formulas(tmp_path):
    out = tmp_path / "t.xlsx"
    rows = json.dumps([[h, "10.0.0.1", "Server", "Windows Server 2022"] for h in HOSTILE])
    _run(tmp_path, f"""
const taken = new Set(['index']);
const a = xlsxSheetName(fixSheetName(1, 'Upgrade to the latest version of Apache Tomcat', 3), taken);
const b = xlsxSheetName("Bob's [weird]: name/with*chars?", taken);
const sheets = [
  {{ name: 'Index', selected: true, freeze: 4, filter: 3, cols: [6, 32],
    rows: [[{{ v: 'Title', s: 'title' }}], [''], [''], [{{ v: '#', s: 'head' }}, {{ v: 'Sheet', s: 'head' }}],
           [1, {{ v: a, s: 'link' }}], [2, {{ v: b, s: 'link' }}]],
    links: [{{ r: 4, c: 1, sheet: a }}, {{ r: 5, c: 1, sheet: b }}] }},
  {{ name: a, freeze: 4, filter: 3, rows: [[{{ v: 'Fix', s: 'title' }}], [''], [{{ v: 'Index', s: 'link' }}],
     ['Host', 'IP', 'Type', 'OS'], ...{rows}], links: [{{ r: 2, c: 0, sheet: 'Index' }}] }},
  {{ name: b, rows: [['x']] }},
];
xlsxBlob(sheets).arrayBuffer().then((buf) => require('fs').writeFileSync({json.dumps(str(out))}, Buffer.from(buf)));
""")
    z = zipfile.ZipFile(io.BytesIO(out.read_bytes()))
    assert z.testzip() is None
    for name in z.namelist():
        ET.fromstring(z.read(name))                    # every part is well-formed XML

    wb = ET.fromstring(z.read("xl/workbook.xml"))
    names = [s.get("name") for s in wb.find("m:sheets", NS)]
    assert names[0] == "Index" and names[1] == "001 Apache Tomcat latest"
    # Excel's rules: 31 characters, none of []:*?/\, unique ignoring case.
    assert all(len(n) <= 31 and not re.search(r"[\[\]:*?/\\]", n) for n in names)
    assert len({n.lower() for n in names}) == len(names)
    assert wb.find("m:definedNames/m:definedName", NS).get("name") == "_xlnm._FilterDatabase"

    index = ET.fromstring(z.read("xl/worksheets/sheet1.xml"))
    links = index.findall("m:hyperlinks/m:hyperlink", NS)
    # A quote inside a sheet name is doubled in a reference, as Excel writes it.
    ref = lambda n: "'" + n.replace("'", "''") + "'!A1"  # noqa: E731
    assert [l.get("location") for l in links] == [ref(names[1]), ref(names[2])]
    assert names[2] == "Bob's -weird-- name-with-chars-"
    assert index.find("m:sheetViews/m:sheetView/m:pane", NS).get("ySplit") == "4"

    sheet = ET.fromstring(z.read("xl/worksheets/sheet2.xml"))
    assert sheet.find(".//m:f", NS) is None            # nothing is a formula
    hosts = [c.findtext("m:is/m:t", namespaces=NS) for c in sheet.iterfind(".//m:c", NS)
             if c.get("r", "").startswith("A") and int(c.get("r")[1:]) >= 5]
    assert hosts == ["=cmd|' /C calc'!A0", "+SUM(1,2)", "<b>&amp;</b>", "badchar", "@risk"]
    assert sheet.find("m:hyperlinks/m:hyperlink", NS).get("location") == "'Index'!A1"


@needs_node
def test_fix_titles_become_short_numbered_tab_names(tmp_path):
    titles = [
        "2026-11 Cumulative Update for Microsoft Windows Server 2025, version 24H2 (KB5135386)",
        "2026-11 Cumulative Update for Microsoft Windows 11, version 25H2 (KB5135385)",
        "Upgrade Apache Tomcat to the latest available version",
        "Update Microsoft Edge to the latest version",
        "Red Hat Enterprise Linux: install the package updates",
        "One of these, depending on the installed version: Upgrade to Azul Zulu 17.0.12; Upgrade to Azul Zulu 21.0.4",
    ]
    out = _run(tmp_path, f"""
const t = {json.dumps(titles)};
console.log(JSON.stringify(t.map((x, i) => fixSheetName(i + 1, x, 3))));
""")
    assert json.loads(out) == [
        "001 CU WS2025 24H2 KB5135386",
        "002 CU Win11 25H2 KB5135385",
        "003 Apache Tomcat latest",
        "004 Edge latest",
        "005 RHEL packages",
        "006 Azul Zulu 17.0.12",
    ]


def test_the_solutions_view_asks_what_to_export(tmp_path):
    html = TestClient(app).get("/vm/sweeps").text
    assert html.count('id="csv"') == 1
    assert "askGroupExport()" in html and "exportGroupsWorkbook(" in html
    assert "'Export…' : 'Export CSV'" in html
    # The dialog's options: summary CSV or one sheet per fix; all, endpoints, servers.
    for v in ("opt('xfmt', 'csv'", "opt('xfmt', 'xlsx'", "opt('xscope', 'endpoint', 'Endpoints'",
              "opt('xscope', 'server', 'Servers'"):
        assert v in html, v
    if NODE is None:
        pytest.skip("node is not installed; the markup checks above still ran")
    for n, js in enumerate(re.findall(r"<script nonce=[^>]*>(.*?)</script>", html, re.S)):
        f = tmp_path / f"inline{n}.js"
        f.write_text(js, encoding="utf-8")
        done = subprocess.run([NODE, "--check", str(f)], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr[:500]
