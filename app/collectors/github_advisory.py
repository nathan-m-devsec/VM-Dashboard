"""GitHub Advisory Database.

Application dependencies - the product plane. Works unauthenticated at a low
rate limit; set EW_GITHUB_TOKEN (a token with no scopes is enough) to raise it.

The AI-ecosystem packages are queried separately and land on the ai_intel lane,
which never drops.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from app.collectors.base import Collector, RawItem, parse_dt
from app.config import settings

log = logging.getLogger(__name__)

API = "https://api.github.com/advisories"

# How far back the malware feed will walk before it stops. One page of 100 holds
# about three days (26-44 advisories are published a day), so five pages is
# roughly a fortnight: enough that a missed long weekend, a VPN outage or a
# broken upstream stage backfills itself on the next successful run instead of
# losing those advisories permanently.
#
# The ceiling exists because this is unauthenticated at 60 requests an hour
# until EW_GITHUB_TOKEN is set. Hitting it is logged as a warning rather than
# passed over, because "we stopped before we ran out of feed" is exactly the
# state nobody would otherwise notice.
MAX_MALWARE_PAGES = 5

# Packages that carry the AI attack surface into the product plane.
AI_PACKAGES = [
    "litellm", "langchain", "langflow", "mcp", "transformers",
    "llama-index", "open-webui", "vllm",
]


class GithubAdvisoryCollector(Collector):
    name = "GitHub Advisory DB"
    lane = "vendor_advisory"
    kind = "api"
    url = API
    follow_hosts = ("api.github.com",)   # Link: rel=next, sent with the token
    auth_kind = "token_optional"

    def __init__(self, ai_only: bool = False, malware_only: bool = False):
        self.ai_only = ai_only
        self.malware_only = malware_only
        if ai_only:
            self.name = "GitHub Advisory DB - AI packages"
            self.lane = "ai_intel"
        if malware_only:
            self.name = "GitHub Advisory DB - malicious packages"
            self.lane = "malicious_package"

    def _headers(self) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if settings.github_token:
            h["Authorization"] = f"Bearer {settings.github_token}"
        return h

    def fetch(self) -> list[RawItem]:
        items: dict[str, RawItem] = {}

        if self.ai_only:
            for pkg in AI_PACKAGES:
                payload = self.get(
                    API,
                    params={"affects": pkg, "per_page": 20, "sort": "published", "direction": "desc"},
                    headers=self._headers(),
                )
                for adv in payload:
                    item = self._to_item(adv)
                    if item:
                        items.setdefault(item.external_id, item)
        elif self.malware_only:
            # NO SEVERITY FILTER, AND THAT IS THE POINT. Malware advisories are
            # published as `critical` with no CVE, so the `severity: high` the
            # branch below sends returns 11 of 100 -- a 90% loss that looks
            # exactly like a working feed.
            #
            # These come from GitHub's own ingest of the OpenSSF
            # malicious-packages dataset: npm, PyPI, Maven, RubyGems, NuGet, Go,
            # crates.io and Composer. ~33 a day, so this is a standing check
            # rather than an occasional alert.
            for adv in self._malware_pages():
                item = self._to_item(adv)
                if item:
                    items.setdefault(item.external_id, item)
        else:
            payload = self.get(
                API,
                params={"per_page": 100, "sort": "published", "direction": "desc", "severity": "high"},
                headers=self._headers(),
            )
            for adv in payload:
                item = self._to_item(adv)
                if item:
                    items.setdefault(item.external_id, item)

        return list(items.values())

    def _malware_pages(self) -> list[dict]:
        """Walk the malware feed back as far as the collection window.

        CURSOR PAGINATION, NOT `page=N`. This endpoint ignores `page` silently:
        asking for page 2 returns page 1 again, with the same newest advisory at
        the top. A page counter would therefore re-fetch the first hundred
        forever and look exactly like it was working. The only way through the
        feed is the opaque `after=` cursor in the `Link: rel="next"` header, so
        this reads the header and follows it.

        It stops at the first of three things: no next link, a page whose oldest
        advisory is already behind the collection window, or MAX_MALWARE_PAGES.
        On a daily run the window ends it after two pages.
        """
        cutoff = (datetime.now(timezone.utc)
                  - timedelta(days=settings.collect_window_days))
        url: str | None = API
        params: dict | None = {"type": "malware", "per_page": 100,
                               "sort": "published", "direction": "desc"}
        out: list[dict] = []

        for page in range(1, MAX_MALWARE_PAGES + 1):
            resp = self.get(url, params=params, headers=self._headers(),
                            expect="response")
            batch = resp.json()
            if not batch:
                break
            out.extend(batch)

            oldest = parse_dt(batch[-1].get("published_at"))
            if oldest and oldest.replace(tzinfo=timezone.utc) < cutoff:
                break

            nxt = resp.links.get("next", {}).get("url")
            if not nxt:
                break
            # The cursor is already in the next URL; sending `params` again
            # would duplicate the query string.
            url, params = self.followed(nxt), None

            if page == MAX_MALWARE_PAGES:
                log.warning(
                    "%s: stopped at the %d-page ceiling with the feed still "
                    "going back further than the %d-day window; malware "
                    "advisories older than %s were not collected",
                    self.name, MAX_MALWARE_PAGES, settings.collect_window_days,
                    batch[-1].get("published_at"))

        return out

    @staticmethod
    def _to_item(adv: dict) -> RawItem | None:
        ghsa = adv.get("ghsa_id")
        if not ghsa:
            return None

        vulns = adv.get("vulnerabilities") or []
        first = vulns[0] if vulns else {}
        pkg = (first.get("package") or {})
        ecosystem = pkg.get("ecosystem") or ""
        pkg_name = pkg.get("name") or ""
        fixed = [
            v.get("first_patched_version")
            for v in vulns
            if v.get("first_patched_version")
        ]

        return RawItem(
            external_id=ghsa,
            title=f"{pkg_name or ghsa}: {adv.get('summary') or 'advisory'}"[:200],
            label=pkg_name or ghsa,
            summary=(adv.get("description") or adv.get("summary") or "")[:1500],
            url=adv.get("html_url"),
            published_at=parse_dt(adv.get("published_at")),
            cve_id=adv.get("cve_id"),
            extra={
                "vendor": ecosystem or "GitHub Advisory",
                "product": pkg_name,
                "ghsa_id": ghsa,
                "severity": adv.get("severity"),
                "cvss_score": ((adv.get("cvss") or {}).get("score")),
                "fixed_versions": list(dict.fromkeys(fixed))[:6],
                "vulnerable_range": first.get("vulnerable_version_range"),
                "plane_hint": "product",
                "origin": "github",
                # No package: the product as the text names it, for the
                # "does anyone here run this?" gate only (collect.py).
                "named_product": None if pkg_name else named_product(
                    adv.get("summary") or adv.get("description") or ""),
            },
        )


# "sshd in OpenSSH before 10.6p2 on Linux ..." -- the NVD sentence shape a
# package-less GitHub advisory copies. Without this, GHSA-4fcc-vm97-gx3x was
# dropped as "no host in the inventory runs this product" from an estate with
# 68 OpenSSH hosts.
_NAMED = re.compile(
    r"(?:^|\bin\s+)([A-Z][A-Za-z0-9+._-]{2,30}(?:\s[A-Z][A-Za-z0-9+._-]{1,30})?)\s+"
    r"(?:before|through|prior to|up to)\s+v?\d")
_TOO_BROAD = {"linux", "windows", "android", "apple", "microsoft", "google", "the"}


def named_product(text: str) -> str | None:
    m = _NAMED.search(str(text or "")[:400])
    if not m:
        return None
    name = m.group(1).strip()
    return None if name.lower() in _TOO_BROAD else name
