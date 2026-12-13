"""Software by kind, not by name.

"Show me machines with games installed" had no answer: Rapid7 names software
by vendor and product, never by what it is, so the AI could only guess launcher
names one search at a time, and "game" alone found macOS's own Game Center.
Now software_by_kind has the model judge every product name in one separate
call (app/core/software_kind.py), and only the matches come back.

Pinned here: only names and operating systems are sent, never a hostname; a
line number not on the list is dropped, so no product can be invented; parts
of the OS are kept apart from what somebody installed; the answer is cached;
and export_csv takes the exact product names it returns. No test talks to
OpenAI.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core import ask_tools, brief_facts as bf, software_kind
from app.db import Base
from app.models import Asset

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


class FakeCache:
    def load(self, name):
        return (None, None)


def asset(host, vendor, product, os_release, version="1.0"):
    return Asset(hostname=host, site="UK", plane="corporate", vendor=vendor, product=product,
                 version=version, source_system="rapid7", last_scanned_at=NOW,
                 agent_present=True, credentialed_scan=True, os_release=os_release)


@pytest.fixture
def box(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'k.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)
    s.add_all([
        asset("ACMEUK-LAP-DEMO-101", "Valve Corporation", "Steam", "Microsoft Windows 11"),
        asset("ACMEUK-MAC-DEMO-01", "Unknown", "GameOverlayUI", "Apple Mac OS X 15.7"),
        asset("ACMEUK-MAC-DEMO-02", "Unknown", "GameOverlayUI", "Apple Mac OS X 15.7"),
        asset("ACMEUK-LAP-DEMO-102", "Microsoft", "Excel", "Microsoft Windows 11"),
    ])
    s.commit()
    monkeypatch.setattr(bf, "_vm", lambda: (FakeCache(), {}))
    software_kind._cache.clear()
    tb = ask_tools.Toolbox(s, bf.Pack(send_real_names=False))
    tb._found, tb.sweep_at = {}, None          # no Rapid7 sweep in these tests
    yield tb
    s.close()


def fake_openai(monkeypatch, matches):
    """Stand in for OpenAI: record what was sent, answer with `matches`."""
    sent = []

    def post(body, endpoint="chat/completions"):
        sent.append(body)
        return {"output": [{"type": "message", "content": [
            {"type": "output_text", "text": json.dumps({"matches": matches})}]}]}

    monkeypatch.setattr(software_kind, "post", post)
    return sent


def lines_sent(sent) -> list[str]:
    return sent[0]["input"][1]["content"].splitlines()


def number_of(sent, product) -> int:
    return next(int(line.split("\t")[0]) for line in lines_sent(sent) if f"\t{product}\t" in line)


def test_only_names_and_operating_systems_are_sent(box, monkeypatch):
    sent = fake_openai(monkeypatch, [])
    box.run("software_by_kind", {"kind": "games"})
    body = json.dumps(sent[0])
    assert "ACMEUK" not in body and "LAP101" not in body and "MAC01" not in body
    assert sent[0]["store"] is False
    rows = {line.split("\t")[2]: line.split("\t")[3] for line in lines_sent(sent)}
    assert rows == {"Excel": "Windows", "GameOverlayUI": "macOS", "Steam": "Windows"}


def test_matches_come_back_with_host_counts_and_the_os_apart(box, monkeypatch):
    sent = fake_openai(monkeypatch, [])
    box.run("software_by_kind", {"kind": "games"})               # learn the numbering
    software_kind._cache.clear()
    steam, overlay = number_of(sent, "Steam"), number_of(sent, "GameOverlayUI")
    fake_openai(monkeypatch, [
        {"n": overlay, "why": "macOS game overlay", "built_in": True},
        {"n": steam, "why": "Valve's game launcher", "built_in": False},
        {"n": 999, "why": "not on the list"},                     # dropped: cannot be invented
        {"n": "x"},
    ])
    box.pack = bf.Pack(send_real_names=False)
    box.run("software_by_kind", {"kind": "games"})
    sec = box.pack.sections["software_kind"]
    first, second = sec["items"]
    assert (first["product"], first["comes_with_the_os"], first["hosts"]) == ("Steam", False, 1)
    assert (second["product"], second["comes_with_the_os"], second["hosts"]) == ("GameOverlayUI", True, 2)
    assert sec["installed_by_someone"] == ["Steam"]
    assert all(h.startswith("HOST-") for it in sec["items"] for h in it["sample_hosts"])


def test_the_same_kind_is_asked_once_a_day(box, monkeypatch):
    sent = fake_openai(monkeypatch, [])
    box.run("software_by_kind", {"kind": "Crypto  miners"})
    box.run("software_by_kind", {"kind": "crypto miners"})
    assert len(sent) == 1


def test_openai_failing_is_said_not_raised(box, monkeypatch):
    def post(body, endpoint="chat/completions"):
        raise software_kind.BriefError("OpenAI did not answer within 90s.")

    monkeypatch.setattr(software_kind, "post", post)
    out = box.run("software_by_kind", {"kind": "games"})
    assert "Could not judge the software list" in out["note"]


def test_the_csv_takes_the_exact_products(box):
    box.run("export_csv", {"kind": "software", "products": ["Steam", "GameOverlayUI"]})
    export = box.exports[0]
    assert export["rows"] == 3
    assert "ACMEUK-LAP-DEMO-101" in export["csv"] and "ACMEUK-LAP-DEMO-102" not in export["csv"]


def test_the_ai_is_told_when_to_use_it():
    assert "software_by_kind" in ask_tools.NAMES
    from app.core.ask_ai import SYSTEM
    assert "software_by_kind" in SYSTEM and "comes_with_the_os" in SYSTEM
