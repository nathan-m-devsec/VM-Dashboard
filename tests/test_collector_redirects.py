"""Feeds do not steer the collectors' requests.

Redirects are followed one hop at a time and checked; a hop to another host
loses the API key; nothing reaches a private address; bodies are capped; and a
URL read out of a feed is fetched only from that collector's own hosts. All
offline: httpx.MockTransport stands in for the network.
"""
from __future__ import annotations

import gzip
import json

import httpx
import pytest

from app.collectors import base
from app.collectors.base import Collector, CollectorError
from app.collectors.github_advisory import GithubAdvisoryCollector

PUBLIC = {"api.example": "93.184.216.34", "other.example": "93.184.216.35",
          "api.github.com": "140.82.112.6", "intranet.example": "10.1.2.3"}


class Probe(Collector):
    name = "probe"
    follow_hosts = ("api.example",)

    def fetch(self):
        return []


@pytest.fixture
def net(monkeypatch):
    """Route every collector request to `handler`, record what was asked, and
    answer DNS from PUBLIC instead of the real resolver."""
    seen: list[httpx.Request] = []
    state = {"handler": lambda req: httpx.Response(200, json={})}

    def handle(req):
        seen.append(req)
        return state["handler"](req)

    real = httpx.Client
    monkeypatch.setattr(base.httpx, "Client",
                        lambda **kw: real(transport=httpx.MockTransport(handle), **kw))

    def resolve(host, *a, **k):
        if host not in PUBLIC:
            raise OSError("no such host")
        return [(2, 1, 6, "", (PUBLIC[host], 0))]
    monkeypatch.setattr(base.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(base.time, "sleep", lambda s: None)

    def use(handler):
        state["handler"] = handler
    return seen, use


def redirect(to, code=302):
    return httpx.Response(code, headers={"Location": to})


# ------------------------------------------------------------ redirects

def test_a_cross_host_redirect_drops_the_api_key(net):
    seen, use = net
    use(lambda r: redirect("https://other.example/x") if r.url.host == "api.example"
        else httpx.Response(200, json={"ok": True}))
    assert Probe().get("https://api.example/cves", headers={"apiKey": "secret"}) == {"ok": True}
    assert seen[0].headers.get("apikey") == "secret"
    assert "apikey" not in seen[1].headers and seen[1].headers.get("user-agent")


def test_a_same_host_redirect_keeps_it(net):
    seen, use = net
    use(lambda r: redirect("/v2") if r.url.path == "/v1" else httpx.Response(200, json={}))
    Probe().get("https://api.example/v1", headers={"apiKey": "secret"})
    assert seen[1].url.path == "/v2" and seen[1].headers.get("apikey") == "secret"


@pytest.mark.parametrize("target", [
    "https://127.0.0.1/admin", "https://169.254.169.254/latest/meta-data/",
    "https://10.0.0.5/", "https://[::1]/", "https://localhost:8020/api",
    "https://intranet.example/",          # a name that resolves to a private address
])
def test_a_redirect_to_an_internal_address_is_refused(net, target):
    seen, use = net
    use(lambda r: redirect(target))
    with pytest.raises(CollectorError, match="internal address"):
        Probe().get("https://api.example/feed")
    assert len(seen) == 1                   # never asked


def test_a_redirect_from_https_down_to_http_is_refused(net):
    seen, use = net
    use(lambda r: redirect("http://other.example/x"))
    with pytest.raises(CollectorError, match="refused a redirect"):
        Probe().get("https://api.example/feed")
    assert len(seen) == 1


def test_a_redirect_loop_ends(net):
    seen, use = net
    use(lambda r: redirect("https://api.example/again"))
    with pytest.raises(CollectorError, match="redirects"):
        Probe().get("https://api.example/feed")
    assert len(seen) == base.MAX_REDIRECTS + 1


# ------------------------------------------------------------ body cap

def test_a_body_over_the_cap_is_refused(net, monkeypatch):
    seen, use = net
    monkeypatch.setattr(base, "MAX_BODY", 1000)
    use(lambda r: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(CollectorError, match="larger than"):
        Probe().get("https://api.example/feed", expect="text")


def test_the_cap_counts_the_decoded_body(net, monkeypatch):
    """A small gzip that unpacks huge is stopped as it unpacks."""
    seen, use = net
    monkeypatch.setattr(base, "MAX_BODY", 10_000)
    use(lambda r: httpx.Response(200, headers={"Content-Encoding": "gzip"},
                                 content=gzip.compress(b"0" * 1_000_000)))
    with pytest.raises(CollectorError, match="larger than"):
        Probe().get("https://api.example/feed", expect="text")


def test_responses_still_read_as_before(net):
    seen, use = net
    body = json.dumps({"a": 1}).encode()
    use(lambda r: httpx.Response(200, content=gzip.compress(body),
                                 headers={"Content-Encoding": "gzip",
                                          "Content-Type": "application/json",
                                          "Link": '<https://api.example/p2>; rel="next"'}))
    p = Probe()
    assert p.get("https://api.example/f") == {"a": 1}
    assert p.get("https://api.example/f", expect="text") == '{"a": 1}'
    assert p.get("https://api.example/f", expect="bytes") == body
    r = p.get("https://api.example/f", expect="response")
    assert r.json() == {"a": 1} and r.links["next"]["url"] == "https://api.example/p2"


# ------------------------------------------------------------ feed-supplied URLs

@pytest.mark.parametrize("url,ok", [
    ("https://api.example/doc/1", "https://api.example/doc/1"),
    ("https://sub.api.example/doc", "https://sub.api.example/doc"),
    ("http://api.example/doc", "https://api.example/doc"),     # asked for over https
    ("https://evil.example/doc", None),
    ("https://api.example.evil.example/doc", None),
    ("https://user:pw@api.example/doc", None),
    ("ftp://api.example/doc", None),
    ("", None),
])
def test_only_the_collectors_own_hosts_are_followed(url, ok):
    if ok:
        assert Probe().followed(url) == ok
    else:
        with pytest.raises(CollectorError, match="may not"):
            Probe().followed(url)


def test_a_github_next_link_to_another_host_is_not_fetched(net, monkeypatch):
    seen, use = net
    monkeypatch.setattr(base.settings, "github_token", "ghp_test")
    from app.collectors import github_advisory
    monkeypatch.setattr(github_advisory.settings, "github_token", "ghp_test")
    use(lambda r: httpx.Response(200, json=[{"published_at": "2099-01-01T00:00:00Z"}],
                                 headers={"Link": '<https://evil.example/steal>; rel="next"'}))
    with pytest.raises(CollectorError, match="may not"):
        GithubAdvisoryCollector()._malware_pages()
    assert [r.url.host for r in seen] == ["api.github.com"]
