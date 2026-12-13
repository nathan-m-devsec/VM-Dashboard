"""Collector base class and the shared HTTP client.

Every collector returns RawItem objects and never touches the database. The
collect job owns persistence, dispositioning and source health. That split is
what lets a Rapid7 collector drop in later without changing anything else.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import socket
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree

import httpx

from app.config import settings

log = logging.getLogger("exposurewall.collect")

# Use the operating system trust store rather than certifi's bundle. On a
# corporate network with TLS inspection the interception CA is installed in the
# OS store and nowhere else, so certifi-only verification fails on every feed.
# This keeps verification ON - it is not `verify=False`.
try:
    import truststore

    truststore.inject_into_ssl()
except ImportError:  # pragma: no cover - genuinely optional off a corporate network
    # WARNING, not debug. On a network with TLS interception this is the difference between every
    # feed working and every feed failing CERTIFICATE_VERIFY_FAILED, and a debug
    # line meant the cause was invisible while the pipeline still said "ok".
    log.warning(
        "truststore is not installed - falling back to certifi's CA bundle. "
        "On a network that inspects TLS this will fail every HTTPS feed; "
        "install it with: pip install truststore"
    )


@dataclass
class RawItem:
    """One thing a feed said. Not yet an Item row, not yet dispositioned."""

    external_id: str
    title: str
    summary: str = ""
    url: str | None = None
    published_at: datetime | None = None
    cve_id: str | None = None
    # The prefix THIS COLLECTOR prepended to `title`, if it prepended one.
    # Declared rather than derived: splitting a title on its first colon would
    # mistake a published headline's own punctuation for a label we wrote.
    label: str | None = None
    # Anything the collector wants the enrich/resolve stage to see.
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def content_hash(self) -> str:
        blob = f"{self.external_id}|{self.title}|{self.summary}".encode("utf-8", "replace")
        return hashlib.sha256(blob).hexdigest()


class CollectorError(RuntimeError):
    pass


def brief(exc: BaseException) -> str:
    """A library failure as a page may show it: its kind and, for an HTTP
    error, the status ("ConnectTimeout", "HTTPStatusError 403"). Its own text
    carries the full URL, query string and all, and belongs in the log."""
    name = type(exc).__name__
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return f"{name} {status}" if isinstance(status, int) else name


def for_people(exc: BaseException) -> str:
    """Our own CollectorError as written; anything else, briefly."""
    return str(exc)[:500] if isinstance(exc, CollectorError) else brief(exc)


class Collector(ABC):
    """Subclasses set the class attributes and implement fetch()."""

    name: str = "unnamed"
    lane: str = "general_news"
    kind: str = "api"          # api | rss | json
    url: str = ""
    auth_kind: str = "none"    # none | api_key | token
    enabled: bool = True

    # Set False on feeds that only produce vulnerability records (EPSS, KEV
    # bulk data) rather than intake items.
    produces_items: bool = True

    # Per-feed overrides of the global HTTP settings; None means the setting.
    # NVD's 2,000-record pages can take longer than 30 s to come back
    # (nvd.NvdCollector).
    timeout: float | None = None
    retries: int | None = None
    max_wait: float = 30.0

    @abstractmethod
    def fetch(self) -> list[RawItem]:
        """Pull the feed. Raise CollectorError on anything unrecoverable."""

    # ---------------------------------------------------------------- http

    def get(
        self,
        url: str,
        params: dict | None = None,
        headers: dict | None = None,
        expect: str = "json",
    ) -> Any:
        """GET with retry and exponential backoff. Honours Retry-After."""
        hdrs = {"User-Agent": settings.user_agent, "Accept": "*/*"}
        if headers:
            hdrs.update(headers)

        tries = self.retries or settings.http_retries
        last: Exception | None = None
        for attempt in range(1, tries + 1):
            try:
                with httpx.Client(timeout=self.timeout or settings.http_timeout,
                                  follow_redirects=False) as c:
                    r = _fetch(c, url, params, hdrs)
                if r.status_code == 429 or r.status_code >= 500:
                    wait = float(r.headers.get("Retry-After", 0)) or min(2 ** attempt, self.max_wait)
                    log.warning("%s: HTTP %s, retrying in %.0fs", self.name, r.status_code, wait)
                    time.sleep(wait)
                    last = CollectorError(f"HTTP {r.status_code}")
                    continue
                r.raise_for_status()
                if expect == "json":
                    return r.json()
                if expect == "bytes":
                    # For a .gz FILE: the server sends application/gzip with no
                    # Content-Encoding, so httpx does not decompress it and the
                    # caller gets the archive intact. Decoding it as text would
                    # produce mojibake.
                    return r.content
                if expect == "response":
                    # The whole Response, for a caller that needs the HEADERS as
                    # well as the body -- cursor pagination, where the next page
                    # is only reachable through `Link`. Everything above still
                    # applies: the retries and the Retry-After backoff have
                    # already run by the time this returns.
                    return r
                return r.text
            except (httpx.HTTPError, ValueError) as exc:
                last = exc
                if attempt < tries:
                    wait = min(2 ** attempt, self.max_wait)
                    log.warning("%s: %s, retrying in %ds", self.name, exc, wait)
                    time.sleep(wait)

        log.warning("%s: giving up: %s", self.name, last)
        raise CollectorError(f"{self.name}: giving up after {tries} attempts: "
                             f"{for_people(last) if last else 'no answer'}")

    # Hosts a URL taken FROM a feed may point at -- an advisory link, a
    # document URL, a next-page link. A subdomain of
    # one counts. Empty: this collector follows no feed-supplied URLs.
    follow_hosts: tuple[str, ...] = ()

    def followed(self, url: str) -> str:
        """`url`, if a feed may send us there; CollectorError if not. For URLs
        read out of a feed's own data, before they are fetched. An http link
        to an allowed host is asked for over https (Oracle's feed still has a
        few; the site redirects them there anyway)."""
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower()
        if (parts.scheme in ("http", "https") and not parts.username and not parts.password
                and any(host == h or host.endswith("." + h) for h in self.follow_hosts)):
            return parts._replace(scheme="https").geturl()
        raise CollectorError(f"{self.name}: the feed pointed at a host it may not "
                             f"({host or 'none'}); not fetched")


# ---------------------------------------------------------------- safe GET
#
# What the feeds hand us is not trusted to steer the requests: redirects are followed here, one hop at a time, not by httpx, so each
# is checked. A hop to another host loses every header but the two plain ones
# -- httpx strips only Authorization, so NVD's apiKey went along -- and none
# may land on a private, loopback or link-local address. The body is capped.

MAX_REDIRECTS = 5
# The largest real response is MSRC's monthly CVRF: nearly 48 MB decoded for
# a large month. So a 50 MB cap would cut it off; 200 MB
# leaves room and still stops an endless or bomb body.
MAX_BODY = 200 * 1024 * 1024
_PLAIN_HEADERS = ("user-agent", "accept")


def _internal(host: str) -> bool:
    """True for a host that is, or resolves to, a non-public address."""
    host = (host or "").strip("[]").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addrs = [ipaddress.ip_address(a[4][0].split("%")[0])
                     for a in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]
        except (OSError, ValueError):
            return False            # unresolvable here: the request fails on its own
    return any(not a.is_global for a in addrs)


def _peer_ip(r: httpx.Response) -> str | None:
    """The address the connection actually reached, if the transport says."""
    stream = (r.extensions or {}).get("network_stream")
    if stream is None:
        return None
    try:
        addr = stream.get_extra_info("server_addr")
    except Exception:  # noqa: BLE001 -- a transport that cannot say
        return None
    return str(addr[0]).split("%")[0] if addr else None


def _proxied(client: httpx.Client, url: httpx.URL) -> bool:
    """True when this client sends `url` through a configured proxy."""
    try:
        return client._transport_for_url(url) is not client._transport
    except Exception:  # noqa: BLE001 -- httpx internals moved: assume direct
        return False


def _reached_internal(client: httpx.Client, r: httpx.Response) -> bool:
    """The connection landed on a non-public address. _internal() resolves
    the name once to check it; the client resolves it again to connect, and a name with a zero TTL can answer
    "public" the first time and "10.x" or "127.0.0.1" the second (DNS
    rebinding). So the address the socket reached is checked too, before a
    byte of the body is read. Through a configured proxy the proxy does the
    resolving and the socket reaches the proxy, so there is nothing to check
    here; a transport that cannot report the address (the tests' mock) is not
    refused."""
    if _proxied(client, r.request.url):
        return False
    ip = _peer_ip(r)
    if ip is None:
        return False
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


def _fetch(client: httpx.Client, url: str, params: dict | None, headers: dict,
           cap: int | None = None, public_only: bool = False) -> httpx.Response:
    """GET, following redirects by hand under the rules above. The response
    comes back fully read, at most `cap` bytes (decoded; MAX_BODY unless a
    caller asks for less -- the article check does). `public_only` also
    refuses a connection that reached a non-public address: for a URL a
    person or a page chose (the article check), not a collector's own host."""
    for _hop in range(MAX_REDIRECTS + 1):
        req = client.build_request("GET", url, params=params, headers=headers)
        r = client.send(req, stream=True)
        try:
            if public_only and _reached_internal(client, r):
                raise CollectorError(f"refused: {req.url.host} connected to an internal address")
            if r.is_redirect:
                nxt = r.next_request
                if nxt is None:
                    raise CollectorError("a redirect without a usable Location")
                target = nxt.url
                if target.scheme not in ("http", "https") or (
                        req.url.scheme == "https" and target.scheme != "https"):
                    raise CollectorError(f"refused a redirect to {target.scheme}://{target.host}")
                if _internal(target.host):
                    raise CollectorError(f"refused a redirect to an internal address ({target.host})")
                if target.host != req.url.host:
                    headers = {k: v for k, v in headers.items() if k.lower() in _PLAIN_HEADERS}
                url, params = str(target), None
                continue
            return _read_capped(r, cap)
        finally:
            r.close()
    raise CollectorError(f"more than {MAX_REDIRECTS} redirects")


def _read_capped(r: httpx.Response, cap: int | None = None) -> httpx.Response:
    cap = MAX_BODY if cap is None else cap
    declared = r.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > cap:
        raise CollectorError(f"response larger than {cap // 2**20} MB")
    body = bytearray()
    for chunk in r.iter_bytes():
        body += chunk
        if len(body) > cap:
            raise CollectorError(f"response larger than {cap // 2**20} MB")
    # A fresh Response over the decoded body, so .json(), .text and .links
    # work as before. The encoding headers go: the body is already decoded.
    kept = [(k, v) for k, v in r.headers.multi_items()
            if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(r.status_code, headers=kept, content=bytes(body), request=r.request)


# ---------------------------------------------------------------- helpers


def parse_dt(value: str | None) -> datetime | None:
    """Parse the date formats these feeds actually emit, naive UTC out."""
    if not value:
        return None
    v = value.strip()
    try:
        if v.endswith("Z"):
            v = v[:-1] + "+00:00"
        dt = datetime.fromisoformat(v)
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(value)
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(v[:26], fmt)
        except ValueError:
            continue
    return None


_NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "dc": "http://purl.org/dc/elements/1.1/",
}


def _atom_link(entry):
    """The entry's page, not its first <link>. Blogger (Chrome Releases) lists
    rel="replies" first, the comments feed, so 18 Chrome items linked to an
    http:// feed of comments instead of the post. rel="alternate"
    (or no rel, which means alternate) is the page itself."""
    links = entry.findall(f"{{{_NS['atom']}}}link")
    for link in links:
        if link.get("rel", "alternate") == "alternate":
            return link
    return links[0] if links else None


def parse_rss(xml_text: str) -> list[dict]:
    """Minimal RSS 2.0 / Atom reader. No feedparser dependency."""
    try:
        root = ElementTree.fromstring(xml_text.encode("utf-8", "replace"))
    except ElementTree.ParseError as exc:
        raise CollectorError(f"unparseable feed XML: {exc}") from exc

    out: list[dict] = []

    for item in root.iter("item"):  # RSS 2.0
        out.append(
            {
                "id": _text(item, "guid") or _text(item, "link") or _text(item, "title") or "",
                "title": _text(item, "title") or "",
                "summary": _strip_tags(_text(item, "description") or ""),
                "link": _text(item, "link"),
                "published": _text(item, "pubDate") or _text(item, "dc:date", _NS),
            }
        )

    if not out:  # Atom
        for entry in root.iter(f"{{{_NS['atom']}}}entry"):
            link = _atom_link(entry)
            out.append(
                {
                    "id": _text(entry, f"{{{_NS['atom']}}}id") or "",
                    "title": _text(entry, f"{{{_NS['atom']}}}title") or "",
                    "summary": _strip_tags(
                        _text(entry, f"{{{_NS['atom']}}}summary")
                        or _text(entry, f"{{{_NS['atom']}}}content")
                        or ""
                    ),
                    "link": link.get("href") if link is not None else None,
                    "published": _text(entry, f"{{{_NS['atom']}}}updated")
                    or _text(entry, f"{{{_NS['atom']}}}published"),
                }
            )

    return out


def _text(node, tag: str, ns: dict | None = None) -> str | None:
    found = node.find(tag, ns) if ns else node.find(tag)
    if found is None or found.text is None:
        return None
    return found.text.strip()


# Markup that only appears once a description has been unescaped a second time.
_MARKUP = None


def _strip_tags(html: str) -> str:
    import re
    from html import unescape

    global _MARKUP
    if _MARKUP is None:
        _MARKUP = re.compile(r"</?(?:p|span|div|br|ul|ol|li|a|strong|em|b|i|h[1-6])\b[^>]*>", re.I)

    text = re.sub(r"<[^>]+>", " ", html)
    text = unescape(text)
    # SonicWall's feed escapes its HTML twice, so after one pass the
    # description still reads "<p><span style=...>1) CVE-...". Strip again only
    # when what surfaced is real markup: an advisory that QUOTES a tag ("allows
    # injection of <script>") is text, and keeps it.
    if _MARKUP.search(text):
        text = unescape(re.sub(r"<[^>]+>", " ", text))
    return " ".join(text.split())[:1200]
