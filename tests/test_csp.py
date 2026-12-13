"""Audit #9 and #10: the API docs are off, and a Content-Security-Policy is on.

The policy is only as good as the pages' compliance with it, so most of these
pin the PAGES, not the header: every inline script carries this response's
nonce, and nothing anywhere uses an inline event handler or a javascript: URL --
either of which the policy would silently stop working. Verified in a browser
before enforcing (report-only across all 14 pages, every Software view,
both Sweeps lenses, both panels, "show all"); then, enforced, an injected inline
script, an injected onerror= handler and a script from another origin were all
refused.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app, csp_policy

ROOT = Path(__file__).resolve().parents[1] / "app"
PAGES = ["/", "/intake", "/analyst", "/supply", "/ai", "/intel", "/collection",
         "/vm/overview", "/vm/exposure", "/vm/coverage", "/vm/sweeps", "/vm/software",
         "/vm/patching", "/vm/reports"]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------- audit #9

@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_the_api_map_is_not_published(client, path):
    """It listed every route, the write ones included, to anyone on the port."""
    assert client.get(path).status_code == 404


# --------------------------------------------------------------- audit #10

def nonce_of(resp) -> str:
    m = re.search(r"'nonce-([^']+)'", resp.headers.get("content-security-policy", ""))
    assert m, "no nonce in the policy"
    return m.group(1)


@pytest.mark.parametrize("path", PAGES)
def test_every_inline_script_carries_this_pages_nonce(client, path):
    resp = client.get(path)
    nonce = nonce_of(resp)
    for tag in re.findall(r"<script\b[^>]*>", resp.text):
        if "src=" in tag:
            assert re.search(r'src="/static/', tag), tag          # same origin only
        else:
            assert f'nonce="{nonce}"' in tag, f"{path}: inline script without the nonce"


def test_the_nonce_is_fresh_every_response(client):
    assert nonce_of(client.get("/")) != nonce_of(client.get("/"))


def test_nothing_uses_an_inline_handler_or_javascript_url():
    """The policy refuses both, and the failure is silent: the button just stops
    working. Five existed (four Overview tiles, and vm.js's 'show all')."""
    handler = re.compile(r"\son[a-z]+\s*=\s*[\"'`]", re.I)
    bad = []
    for f in list((ROOT / "templates").rglob("*.html")) + list((ROOT / "static").glob("*.js")):
        text = f.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            if handler.search(line) or "javascript:" in line.lower():
                bad.append(f"{f.relative_to(ROOT)}:{i}")
    assert not bad, bad


def test_nothing_needs_eval():
    bad = [f.name for f in (ROOT / "static").glob("*.js")
           if re.search(r"\beval\(|new Function\(|set(?:Timeout|Interval)\(\s*['\"`]",
                        f.read_text(encoding="utf-8"))]
    assert not bad


def test_the_policy_says_what_it_should():
    p = csp_policy("abc")
    directives = dict(d.split(" ", 1) for d in p.split("; "))
    assert directives["script-src"] == "'self' 'nonce-abc'"          # no unsafe-inline/eval
    assert directives["object-src"] == "'none'"
    assert directives["frame-ancestors"] == "'none'"
    assert directives["base-uri"] == "'self'"
    # A nonce on style-src would make browsers IGNORE 'unsafe-inline' and drop
    # every style= attribute on the board.
    assert "nonce" not in directives["style-src"] and "'unsafe-inline'" in directives["style-src"]


def test_no_page_reaches_a_third_party_host(client):
    """Fonts are self-hosted: the policy
    names no other host, and no page links one."""
    p = csp_policy("abc")
    assert "https://" not in p and "http://" not in p
    directives = dict(d.split(" ", 1) for d in p.split("; "))
    assert directives["font-src"] == "'self'"
    html = client.get("/").text
    assert "/static/fonts/fonts.css" in html
    assert not re.search(r'<link[^>]+href="https?://', html)


def test_every_self_hosted_font_file_exists_and_is_served(client):
    css = client.get("/static/fonts/fonts.css")
    assert css.status_code == 200
    files = re.findall(r"url\(\./([^)]+\.woff2)\)", css.text)
    assert len(files) == 10 and {"Inter", "Archivo", "IBM Plex Mono"} == set(
        re.findall(r"font-family: '([^']+)'", css.text))
    for f in files:
        r = client.get(f"/static/fonts/{f}")
        assert r.status_code == 200 and r.content[:4] == b"wOF2", f


@pytest.mark.parametrize("mode,header", [("enforce", "content-security-policy"),
                                         ("report", "content-security-policy-report-only")])
def test_the_mode_switch(client, monkeypatch, mode, header):
    from app.config import settings

    monkeypatch.setattr(settings, "csp", mode)
    assert header in client.get("/").headers


def test_off_means_off(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "csp", "off")
    h = client.get("/").headers
    assert "content-security-policy" not in h and "content-security-policy-report-only" not in h


def test_the_landing_page_links_are_links(client):
    """Overview tiles were div onclick="location=..." -- blocked by the policy,
    and not reachable by keyboard either. The Overview was retired into
    Posture; its links are anchors too."""
    html = client.get("/").text
    assert re.search(r'<a class="nx-textbtn" href="/queue">', html)
    assert "onclick" not in html
