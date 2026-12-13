"""Reading an article for the article check: from a link someone pasted, or
from text they pasted.

A pasted link points this server somewhere a person chose. A collector's URL
is written in code; this one is not, so the server should not be usable to
reach anything a person on the internet could not reach themselves:

  - http or https only, the standard ports only, no user:password@ in it,
    at most 2,000 characters;
  - the host must be public. It is resolved first, and a private, loopback,
    link-local or otherwise non-public address is refused -- the intranet,
    the cloud metadata address, this machine. Every redirect is checked the
    same way, one hop at a time (collectors/base._fetch), and an https page may not redirect to http. The address each
    connection actually reached is checked as well, so a name that resolves
    "public" for the check and "internal" for the connection (DNS rebinding)
    is still refused;
  - no cookies, no credentials, no headers but a plain User-Agent and Accept:
    the request carries nothing of Acme's;
  - a 3 MB cap on the body, a short timeout, and only web pages or plain text
    are read. A PDF or anything else is refused with "paste the text";
  - the page is turned into plain text here, and everything hidden from a
    reader -- scripts, styles, display:none, zero-width characters -- is
    removed before any of it reaches the model (ai_guard.clean).

The address can still name a real site that answers with rubbish or with
instructions for the model. That is why the article goes to the model inside
an untrusted-data block, and why what the model says back is checked.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from app.collectors import base as _base
from app.config import settings
from app.core import ai_guard

URL_MAX = 2000
BODY_CAP = 3 * 1024 * 1024
TIMEOUT_S = 20.0
TEXT_MAX = 40_000          # what is kept and sent: a long article, not a book
TEXT_MIN = 200             # less than this is a cookie wall or a script shell
TITLE_MAX = 300
LINKS_MAX = 60
_TYPES = ("text/html", "application/xhtml+xml", "text/plain")


class ArticleError(Exception):
    """Something to tell the person, word for word."""


@dataclass
class Article:
    text: str
    title: str = ""
    url: str | None = None           # where it was read from, after redirects
    links: list[str] = field(default_factory=list)   # links in the article itself
    title_from_text: bool = False    # no title given: the text's first line


# ------------------------------------------------------------- the link

def check_url(url: str) -> str:
    """The link, tidied, if it may be fetched; ArticleError if not."""
    url = str(url or "").strip()
    if not url:
        raise ArticleError("Paste a link.")
    if len(url) > URL_MAX or any(ch.isspace() for ch in url):
        raise ArticleError("That link is too long or has spaces in it.")
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ArticleError("Only http and https links can be read.")
    if parts.username or parts.password:
        raise ArticleError("Links with a user name or password in them are not read.")
    try:
        port = parts.port
    except ValueError:
        raise ArticleError("That link's port is not valid.") from None
    if port not in (None, 80, 443):
        raise ArticleError("Only links on the standard web ports are read.")
    host = (parts.hostname or "").lower()
    if not host or "." not in host.strip("[]"):
        raise ArticleError("That link has no public web address in it.")
    if _base._internal(host):
        raise ArticleError("That link points at a private or internal address, so it was "
                           "not read.")
    return parts.geturl()


def fetch(url: str) -> Article:
    """Read a public web page as plain text."""
    url = check_url(url)
    headers = {"User-Agent": settings.user_agent,
               "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9"}
    try:
        with httpx.Client(timeout=TIMEOUT_S, follow_redirects=False) as client:
            r = _base._fetch(client, url, None, headers, cap=BODY_CAP, public_only=True)
    except _base.CollectorError as exc:
        raise ArticleError(f"The page could not be read: {exc}.") from None
    except httpx.TimeoutException:
        raise ArticleError(f"The site did not answer within {TIMEOUT_S:.0f} seconds. "
                           "Paste the article's text instead.") from None
    except httpx.HTTPError as exc:
        raise ArticleError(f"The page could not be read ({_base.brief(exc)}).") from None
    if r.status_code in (401, 402, 403, 429, 451):
        raise ArticleError(f"The site refused to send the page (HTTP {r.status_code}); many "
                           "news sites block automated readers. Paste the article's text "
                           "instead.")
    if r.status_code >= 400:
        raise ArticleError(f"The site answered HTTP {r.status_code}.")
    ctype = r.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype and ctype not in _TYPES:
        raise ArticleError(f"That link is not a web page ({ctype or 'unknown type'}). "
                           "Paste the article's text instead.")
    final = str(r.request.url) if r.request else url
    if ctype == "text/plain":
        art = from_text(r.text, url=final)
    else:
        art = from_html(r.text, final)
    if len(art.text) < TEXT_MIN:
        raise ArticleError("Hardly any text came back from that page (it may need a browser "
                           "or a sign-in). Paste the article's text instead.")
    return art


# ------------------------------------------------------------- the text

_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"'()\[\]]{4,2000}", re.I)


def from_text(text: str, *, title: str = "", url: str | None = None) -> Article:
    """Pasted (or plain-text) article, cleaned and capped."""
    text = ai_guard.clean(text, TEXT_MAX)
    if len(text) < TEXT_MIN and url is None:
        raise ArticleError(f"Paste at least {TEXT_MIN} characters of the article.")
    links = _dedupe(u.rstrip(".,;:") for u in _URL_IN_TEXT.findall(text))
    given = ai_guard.clean(title, TITLE_MAX).strip()
    return Article(text=text, title=given or _first_line(text), url=url, links=links,
                   title_from_text=not given)


def from_html(html: str, url: str) -> Article:
    """A web page as a reader sees its article: hidden parts removed first,
    then the text of <article> (or <main>, or the body), without menus,
    headers, footers, forms or scripts."""
    html = ai_guard._strip_hidden(html[: BODY_CAP])      # display:none, scripts, comments
    p = _Reader()
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 -- a broken page still has text
        pass
    joined = {k: _tidy("".join(v)) for k, v in p.parts.items()}
    scope = max(("article", "main"), key=lambda k: len(joined[k].strip()))
    if len(joined[scope].strip()) < 800:
        scope = "body"
    text = ai_guard.clean(joined[scope], TEXT_MAX)
    links = []
    for href in (p.links["article"] if scope == "article" else p.links["body"]):
        full = urljoin(url, href)
        if ai_guard.safe_url(full):
            links.append(full.split("#")[0])
    title = ai_guard.clean(p.title or _first_line(text), TITLE_MAX).strip()
    return Article(text=text, title=title, url=url, links=_dedupe(links)[:LINKS_MAX])


def _tidy(text: str) -> str:
    """One space between words, one blank line between blocks at most."""
    lines = [" ".join(ln.split()) for ln in text.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def _first_line(text: str) -> str:
    line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return line[:120]


def _dedupe(items) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


class _Reader(HTMLParser):
    """Text of the page, in three nested scopes: the whole body, <main>, and
    <article>. Chrome around an article (menus, footers, forms) is skipped."""

    SKIP = {"script", "style", "noscript", "template", "svg", "nav", "header", "footer",
            "aside", "form", "button", "select", "iframe", "object"}
    BLOCK = {"p", "div", "li", "br", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "pre",
             "blockquote", "section", "table", "dd", "dt"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = {"body": [], "main": [], "article": []}
        self.links = {"body": [], "article": []}
        self.depth = {"main": 0, "article": 0}
        self.skip = 0
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
            return
        if tag == "title":
            self._in_title = True
        if tag in self.depth:
            self.depth[tag] += 1
        if tag in self.BLOCK:
            self._add("\n")
        if tag == "a" and not self.skip:
            href = dict(attrs).get("href")
            if href and not href.startswith(("#", "javascript:", "mailto:")):
                self.links["body"].append(href)
                if self.depth["article"]:
                    self.links["article"].append(href)

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if tag == "title":
            self._in_title = False
        if tag in self.depth:
            self.depth[tag] = max(0, self.depth[tag] - 1)
        if tag in self.BLOCK:
            self._add("\n")

    def handle_data(self, data):
        if self._in_title and not self.title:
            self.title = " ".join(data.split())
            return
        if not self.skip:
            self._add(data)

    def _add(self, text: str) -> None:
        self.parts["body"].append(text)
        if self.depth["main"]:
            self.parts["main"].append(text)
        if self.depth["article"]:
            self.parts["article"].append(text)
