"""Check that drawer interactions and rendering stay responsive."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOOK_JS = (ROOT / "app/static/look.js").read_text(encoding="utf-8")
LOOK_CSS = (ROOT / "app/static/look.css").read_text(encoding="utf-8")
CHAT_JS = (ROOT / "app/static/chat.js").read_text(encoding="utf-8")
ANALYST = (ROOT / "app/templates/analyst.html").read_text(encoding="utf-8")
EXPOSURE = (ROOT / "app/templates/vm/exposure.html").read_text(encoding="utf-8")
CHAT = (ROOT / "app/templates/chat.html").read_text(encoding="utf-8")
AI = (ROOT / "app/templates/ai.html").read_text(encoding="utf-8")
INTAKE = (ROOT / "app/templates/intake.html").read_text(encoding="utf-8")
COVERAGE = (ROOT / "app/templates/vm/coverage.html").read_text(encoding="utf-8")


def _function(src: str, name: str) -> str:
    start = src.index(f"function {name}(")
    end = src.find("\nfunction ", start + 1)
    return src[start:end if end > 0 else None]


def _rule(selector: str) -> str:
    return LOOK_CSS.split(selector + " {")[1].split("}")[0]


def test_the_analyst_drawer_takes_the_kev_drawers_header_and_figures():
    drawer = _function(ANALYST, "drawerHtml")
    assert '<div class="nx-cvd nx-tdrawer">' in drawer
    assert 'id="dclose"' in drawer and "NX_CLOSE" in drawer
    assert "nxCveStats([['Hosts', t.assets], ['EPSS', t.epss, drift]" in drawer


def test_the_analyst_drawer_keeps_the_hooks_its_script_binds():
    drawer = _function(ANALYST, "drawerHtml")
    for hook in ('id="dreason"', 'data-decide="accepted"', 'data-decide="closed"', 'id="dmsg"',
                 'id="showassets"', 'id="assetlist"', 'id="drawer-spark"'):
        assert hook in drawer, hook


def test_six_drawer_sections_name_themselves_short_enough_for_one_strip():
    assert re.findall(r'<div class="dsec" data-nav="([^"]+)">', ANALYST) == [
        "Why", "Evidence", "EPSS", "Decision", "Hosts", "Sources"]
    assert "s.dataset.nav ||" in LOOK_JS


def test_the_hosts_button_steps_aside_while_the_estate_is_matched():
    loader = ANALYST[ANALYST.index("Matching the estate") - 600:ANALYST.index("Matching the estate")]
    assert "hidden = true" in loader and "disabled = true" in loader


def test_the_known_exploited_flag_has_colours_without_vm_css():
    rule = _rule(".look-next .nx-flag")
    assert "var(--sev-crit-bg, rgba(" in rule and "var(--sev-crit-ink, #" in rule


def test_the_exposure_drawer_draws_a_hundred_findings_at_a_time():
    triage = _function(EXPOSURE, "openTriage")
    assert '<div class="nx-cvd nx-adrawer">' in triage
    # The list itself is the Findings view's (Findings | Solutions).
    assert 'data-dview="findings"' in triage and 'data-dview="solutions"' in triage
    findings = _function(EXPOSURE, "showFindings")
    assert "const PAGE = 100;" in findings and 'id="vmore"' in findings
    assert "vulns.slice(shown, shown + PAGE)" in findings
    # The install-path note is said once above the list, not on every row.
    row = findings[findings.index("const row = (v) =>"):findings.index("const PAGE")]
    assert "No install path" not in row
    assert "with an install path on disk" in findings


def test_chat_lists_the_questions_asked_and_puts_the_box_first_on_a_phone():
    assert '<ol class="cx-hist" id="ch-hist"' in CHAT
    assert "data-turn=" in CHAT_JS and "button[data-turn]" in CHAT_JS
    phone = LOOK_CSS.split("@media (max-width:640px) {\n  .look-next .cx-starters")[1].split("\n}")[0]
    assert ".look-next .cx-rail { order:2;" in phone


def test_ai_vectors_give_the_date_and_the_verdict_room():
    assert 'class="grid wide aivec"' in AI and '<col class="c-when">' in AI
    assert 'style=' not in AI[AI.index('$(\'#vecbody\')'):AI.index("$('#incbody')")]
    assert "width:150px" in _rule(".look-next .aivec .c-when")
    assert "white-space:normal" in _rule(".look-next .aivec td.vmono")


def test_intake_says_a_feeds_note_only_when_the_feed_is_wired():
    # 429 unwired rows each repeated "No advisory feed wired for this vendor".
    assert "${s.feed_wired && s.notes ? `<div class=\"feednote\">" in INTAKE


def test_coverage_shows_the_os_in_the_room_the_table_had_spare():
    assert "<th>OS</th>" in COVERAGE and "<col style=\"width:176px\">" in COVERAGE
    # Nine columns since the device-table look: the IP has its own
    # column; ten with Last user. Every full-width row spans them all.
    assert 'colspan="9"' not in COVERAGE and COVERAGE.count('colspan="10"') == 2
