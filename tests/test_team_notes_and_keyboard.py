"""Three small additions.

  - The AI sees the team's own notes on the vuln-management pages (64 of them:
    CVEs raised with tickets, hosts in progress or pending decommission), the
    last part of the dashboard it could not read - held to the data rule, so a
    hostname in a note goes as its placeholder and an address not at all.
  - Every sortable table header is reachable by keyboard: it takes focus and
    sorts on Enter or Space. Only a mouse could sort before.
  - CVE ids in the Solutions view's panel open the CVE lookup.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.core import ask_tools, brief_facts as bf

ROOT = Path(__file__).resolve().parents[1]
NOTES = {
    "vuln:CVE-2026-30903": {"status": "raised", "ticket": "INC0012345", "note": "",
                            "tags": "", "updated": "2026-08-17"},
    "asset:ACMEUK-LAP-DEMO-101": {"status": "pending_decom", "ticket": "",
                           "note": "Swap for ACMEUK-LAP-DEMO-102 at 10.0.1.20 next week",
                           "tags": "ask Sam", "updated": "2026-10-01"},
    "kb:KB5094126": {"status": "in_progress", "ticket": "", "note": "rolling out",
                     "tags": "", "updated": "2026-06-01"},
}


class FakeCache:
    def load(self, name):
        if name == "annotations":
            return (None, NOTES)
        if name == "rapid7_assets":
            return (None, [{"host_name": "ACMEUK-LAP-DEMO-101"}, {"host_name": "ACMEUK-LAP-DEMO-102"}])
        return (None, None)


@pytest.fixture
def box(monkeypatch):
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache(), {}))
    tb = ask_tools.Toolbox(None, bf.Pack(send_real_names=False))
    # Keyed by short name, as the real one is (it reads the database too).
    monkeypatch.setattr(tb, "known_hosts", lambda: {"acmeuk-lap-demo-101": "ACMEUK-LAP-DEMO-101",
                                                    "acmeuk-lap-demo-102": "ACMEUK-LAP-DEMO-102"})
    return tb


def test_the_notes_are_listed_live_work_first(box):
    sec = box.run("team_notes", {"status": "any"})["sections"]["team_notes"]
    assert [i["status"] for i in sec["items"]] == [
        "in progress", "pending decommission", "raised with the owning team"]
    assert sec["by_status"]["raised with the owning team"] == 1


def test_a_note_keeps_to_the_data_rule(box):
    sec = box.run("team_notes", {"status": "pending_decom"})["sections"]["team_notes"]
    host = sec["items"][0]
    assert host["about"].startswith("HOST-") and host["kind"] == "host"
    assert "ACMEUK" not in json.dumps(box.pack.sections)
    assert "10.0.1.20" not in host["note"] and "[address]" in host["note"]
    assert re.search(r"HOST-\d+", host["note"])        # the other laptop, as its placeholder
    assert host["tags"] == "ask Sam"                  # staff names are allowed


def test_a_cve_or_host_lookup_carries_its_note(box):
    assert box._noted("vuln:CVE-2026-30903")["team_note"]["ticket"] == "INC0012345"
    # Hosts are compared on the short name the page used.
    assert box._noted("asset:acmeuk-lap-demo-101.acme.test")["team_note"]["status"] == "pending decommission"
    assert box._noted("vuln:CVE-2000-0001") == {}


def test_the_ai_is_told_about_them():
    from app.core.ask_ai import SYSTEM

    assert "team_notes" in ask_tools.NAMES and "team_notes" in SYSTEM


VM_JS = (ROOT / "app" / "static" / "vm.js").read_text(encoding="utf-8")
VM_CSS = (ROOT / "app" / "static" / "vm.css").read_text(encoding="utf-8")


def test_sortable_headers_take_focus_and_answer_enter_and_space():
    assert "function focusableHeaders" in VM_JS
    assert "'th.sortable, th[data-sort]'" in VM_JS
    assert re.search(r"e\.key !== 'Enter' && e\.key !== ' '", VM_JS)
    assert "th.sortable:focus-visible, th[data-sort]:focus-visible" in VM_CSS


def test_the_software_page_says_which_column_sorts():
    page = (ROOT / "app" / "templates" / "vm" / "software.html").read_text(encoding="utf-8")
    assert "setAttribute('aria-sort'" in page
    assert 'th[data-sort][aria-sort="descending"]::after' in VM_CSS


def test_solutions_cves_open_the_lookup():
    page = (ROOT / "app" / "templates" / "vm" / "sweeps.html").read_text(encoding="utf-8")
    assert 'href="#cve=${encodeURIComponent(c)}"' in page


# ------------------------------------- typed fields and the data rule

def test_every_typed_field_keeps_to_the_data_rule(box):
    """Decision reasons, tickets, dependency notes and classification reasons
    are typed by people too; they went to the AI as typed."""
    from types import SimpleNamespace

    typed = "patched on ACMEUK-LAP-DEMO-101 at 10.20.30.40 per INC1"
    f = SimpleNamespace(state="accepted", state_by="Alex Analyst", state_at=None,
                        state_reason=typed, review_at=None)
    reason = box._decision(f)["reason"]
    assert "ACMEUK" not in reason and "10.20.30.40" not in reason
    assert re.search(r"HOST-\d+", reason) and "[address]" in reason and "INC1" in reason

    ticket = box._note_view({"status": "in_progress", "ticket": typed})["ticket"]
    assert "ACMEUK" not in ticket and "10.20.30.40" not in ticket

    dep = SimpleNamespace(required_by=typed, note=typed, host_list=None, host_pattern=None,
                          recorded_by="x", recorded_at=None)
    box._reg = ({("v", "p"): {"keep": {"decided_by": "Alex Analyst", "decided_at": "2026-11-03",
                                         "verdict": "keep", "reason": typed}}},
                {("v", "p"): [dep]})
    view = json.dumps(box._register_view({"vendor_key": "v", "product_key": "p"}))
    assert "ACMEUK" not in view and "10.20.30.40" not in view


def test_the_boards_own_wording_keeps_its_version_numbers(box):
    from types import SimpleNamespace

    f = SimpleNamespace(plane="corporate", confidence="confirmed", asset_count=1, evidence={},
                        why="Only ACMEUK-LAP-DEMO-102 runs 4.8.1.0", recommended_action="Upgrade to 4.8.1.1",
                        state="open")
    v = box._verdict(f)
    assert "ACMEUK" not in v["why"] and "4.8.1.0" in v["why"]
    assert v["recommended_action"] == "Upgrade to 4.8.1.1"
