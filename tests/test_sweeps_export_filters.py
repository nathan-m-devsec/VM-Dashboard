"""Sweeps → Solutions export: the dialog chooses severity and exploit/malware
kit for the file itself (e.g. export only severe solutions), starting at the page's filters. The API filters findings before grouping, so a
fix is listed when it closes at least one finding that passes, counted on those."""
from pathlib import Path

from app.core import fix_groups

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/sweeps.html").read_text(encoding="utf-8")


def _v(sev, **kw):
    return {"severity": sev, "exploited": False, "malware": False, **kw}


def test_one_severity_or_several():
    assert fix_groups.matches(_v("Severe"), {"sev": "Severe"}, [])
    assert not fix_groups.matches(_v("Critical"), {"sev": "Severe"}, [])
    both = {"sev": "Critical,Severe"}
    assert fix_groups.matches(_v("Critical"), both, []) and fix_groups.matches(_v("Severe"), both, [])
    assert not fix_groups.matches(_v("Moderate"), both, [])
    assert fix_groups.matches(_v("Moderate"), {"sev": ""}, [])


def test_severity_and_kind_combine():
    f = {"sev": "Severe", "flag": "malware"}
    assert fix_groups.matches(_v("Severe", malware=True), f, [])
    assert not fix_groups.matches(_v("Severe"), f, [])
    assert not fix_groups.matches(_v("Critical", malware=True), f, [])


def test_the_dialog_offers_severity_and_kind_starting_at_the_page():
    for choice in ("['Critical', 'Critical']", "['Severe', 'Severe']",
                   "['Critical,Severe', 'Critical + severe']", "['Moderate', 'Moderate']",
                   "['exploited', 'With a public exploit']", "['malware', 'With a malware kit']"):
        assert choice in PAGE, choice
    assert "opt('xsev', v, l, (filters.sev || '') === v)" in PAGE
    assert "opt('xflag', v, l, (filters.flag || '') === v)" in PAGE
    assert "<h4 style=\"margin-top:14px\">Rapid7 severity</h4>" in PAGE


def test_the_choices_reach_the_request_the_file_name_and_its_heading():
    body = PAGE[PAGE.index("async function groupsFor(pick)"):]
    body = body[:body.index("\n}")]
    for p in ("qs.set('scope', pick.scope);", "qs.set('sev', pick.sev);", "qs.set('flag', pick.flag);"):
        assert p in body, p
    assert "const sev = pick.sev ? `-${pick.sev.toLowerCase().replace(',', '-')}` : '';" in PAGE
    assert "pick.sev ? (SEV_WORD[pick.sev] || `${pick.sev} only`) : ''" in PAGE
    # The page's own filters are not changed by an export.
    xgo = PAGE[PAGE.index("$('#xgo').addEventListener"):PAGE.index("async function groupsFor(pick)")]
    assert "filters.sev =" not in xgo and "view.set" not in xgo
