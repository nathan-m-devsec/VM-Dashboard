"""Vendor PSIRT and news feeds.

Three shapes: RSS/Atom (most vendors, and the news lanes), the Kubernetes
official CVE feed, which is JSON, and Oracle, whose feed names no products (see
OracleSecurityCollector). RSS is configuration, not code - adding a vendor is a
row in FEEDS, and the collect job picks it up.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime

from app.collectors.base import Collector, CollectorError, RawItem, parse_dt, parse_rss
from app.core.lanes import extract_cve
from app.core.versions import parse

log = logging.getLogger("exposurewall.collect")

# Palo Alto ends every title with "(Severity: HIGH)". The vendor's own rating is
# what lets a critical GlobalProtect advisory action rather than merely file.
_TITLE_SEVERITY = re.compile(r"\(Severity:\s*([A-Za-z]+)\)", re.I)
# Cisco publishes every advisory as CSAF JSON beside the page (no login).
CISCO_CSAF = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory"
_CISCO_ID = re.compile(r"/CiscoSecurityAdvisory/([A-Za-z0-9_-]+)")
# SonicWall writes "CVSS Score: 7.2" per CVE in the description. The highest is
# the advisory's: one 9.8 among several 6s is what decides whether it actions.
_CVSS_SCORE = re.compile(r"CVSS(?:v?3(?:\.\d)?)?\s+(?:Base\s+)?Score:\s*(\d{1,2}(?:\.\d)?)", re.I)


def _newest_first(rows: list[dict]) -> list[dict]:
    """Feeds are read newest-first and cut at `limit`. SonicWall's is not in
    date order (a January 2025 post sits between two from 2026), so a plain cut
    would keep old posts and lose new ones. Undated rows keep their place at
    the end; the sort is stable, so an already-ordered feed is unchanged."""
    dated = [(parse_dt(r.get("published")), i, r) for i, r in enumerate(rows)]
    dated.sort(key=lambda t: (t[0] is None, -(t[0].timestamp()) if t[0] else 0, t[1]))
    return [r for _, _, r in dated]


class RssCollector(Collector):
    """One configured RSS/Atom feed."""

    kind = "rss"

    def __init__(
        self,
        name: str,
        url: str,
        lane: str,
        vendor: str | None = None,
        product: str | None = None,
        limit: int = 60,
        title_contains: tuple[str, ...] | None = None,
        products: tuple[dict, ...] | None = None,
        cisco_csaf: bool = False,
    ):
        self.name = name
        self.url = url
        self.lane = lane
        self.vendor = vendor
        self.product = product
        self.limit = limit
        # Some vendor blogs are ONE feed for every product and channel they
        # ship. Chrome Releases carries desktop, Android, iOS and ChromeOS on
        # four channels; attaching vendor="Google" product="Chrome" to all of
        # it would file a ChromeOS dev-channel post as a desktop Chrome
        # advisory. A title must match a configured term before it is kept.
        self.title_contains = tuple(t.lower() for t in (title_contains or ()))
        self.cisco_csaf = cisco_csaf
        # Whole-company PSIRT feeds (Cisco, SonicWall, Palo Alto) cover far more
        # than this estate runs: Cisco's is routers, switches and SD-WAN before
        # it is the VPN client on 436 laptops. Each rule names title words and
        # the ESTATE'S OWN product name for them, because that name is what
        # matches hosts: "Secure Client" does not match "Cisco Secure Client -
        # AnyConnect VPN" (too short a share of it), the inventory's string
        # does. A row matching no rule is skipped, not filed against the vendor.
        # Plus anything the SOC has DECLARED it runs for this vendor -- kit the
        # inventory cannot see, such as Nexus switches (app/core/declared_estate.py).
        from app.core import declared_estate

        rules = list(products or ())
        if rules:
            rules += declared_estate.rss_rules(vendor)
        self.products = tuple(
            {"match": tuple(m.lower() for m in rule["match"]),
             "exclude": tuple(x.lower() for x in rule.get("exclude", ())),
             "product": rule["product"]}
            for rule in rules
        )

    def _wanted(self, title: str) -> bool:
        if not self.title_contains:
            return True
        low = title.lower()
        return any(t in low for t in self.title_contains)

    def _product_for(self, title: str) -> str | None:
        """The estate product a title is about, or None when no rule claims it.
        Only meaningful when `products` is configured; first rule wins. Whole
        words: "apic" must not match "x2apic", nor "asdm" a longer word."""
        low = title.lower()

        def has(word):
            return re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", low) is not None

        for rule in self.products:
            if any(has(m) for m in rule["match"]) and not any(has(x) for x in rule["exclude"]):
                return rule["product"]
        return None

    def fetch(self) -> list[RawItem]:
        xml = self.get(self.url, expect="text")
        rows = _newest_first(parse_rss(xml))[: self.limit]
        items: list[RawItem] = []
        for r in rows:
            title = r.get("title") or ""
            summary = r.get("summary") or ""
            if not title or not self._wanted(title):
                continue
            product = self.product
            if self.products:
                product = self._product_for(title)
                if product is None:
                    continue
            extra = {"vendor": self.vendor, "product": product, "origin": self.name}
            sev = _TITLE_SEVERITY.search(title)
            if sev:
                extra["severity"] = sev.group(1).lower()
            scores = [float(x) for x in _CVSS_SCORE.findall(summary) if float(x) <= 10]
            if scores:
                extra["cvss_score"] = max(scores)
            items.append(
                RawItem(
                    external_id=(r.get("id") or r.get("link") or title)[:290],
                    title=title,
                    summary=summary,
                    url=r.get("link"),
                    published_at=parse_dt(r.get("published")),
                    cve_id=extract_cve(f"{title} {summary}"),
                    extra=extra,
                )
            )
        if self.cisco_csaf:
            for item in items:
                self._add_cisco_csaf(item)
        return items

    def _add_cisco_csaf(self, item: RawItem) -> None:
        """Cisco's RSS carries no severity and no CVEs, so a critical Nexus RCE
        could only ever be FILED. Each advisory is also published as CSAF JSON:
        every CVE in it with its CVSS score. The highest score decides the
        advisory's severity (a hardening bundle of six had one 9.8 among 8.6s),
        and that CVE becomes the item's, so KEV and EPSS can reach it.

        Best effort per advisory: a page that will not load leaves the item as
        the RSS described it."""
        m = _CISCO_ID.search(item.url or "")
        if not m:
            return
        aid = m.group(1)
        try:
            doc = self.get(f"{CISCO_CSAF}/{aid}/csaf/{aid}.json")
        except Exception as exc:  # noqa: BLE001
            log.warning("Cisco CSAF for %s unavailable: %s", aid, exc)
            return
        scored = []
        for v in (doc or {}).get("vulnerabilities") or []:
            best = max(((s.get("cvss_v3") or {}) for s in v.get("scores") or []),
                       key=lambda c: c.get("baseScore") or 0, default={})
            if v.get("cve") and best.get("baseScore") is not None:
                scored.append((float(best["baseScore"]), str(best.get("baseSeverity") or ""), v["cve"]))
        if not scored:
            return
        scored.sort(reverse=True)
        top_score, top_sev, top_cve = scored[0]
        item.cve_id = top_cve
        ranges_by_cve = self._cisco_affected(doc)
        item.extra.update({
            "cvss_score": top_score,
            "severity": top_sev.lower() or None,
            "cves": [c for _, _, c in scored][:20],
            "cve_scores": {c: s for s, _, c in scored[:20]},
            "cisco_advisory_id": aid,
            "ranges_by_cve": ranges_by_cve,
            "affected_ranges": ranges_by_cve.get(top_cve),
        })

    def _cisco_affected(self, doc: dict) -> dict[str, list[dict]]:
        """Each CVE's affected releases, from the CSAF's own enumeration, as
        exact-version ranges on the inventory's product name.

        CVE-2026-76462 stayed "version unknown" on 444 hosts running Secure
        Client 5.1.12.146 while this very file listed 5.1.12.146 among its 58
        affected releases: only the severity was read. A listed release is
        affected; a newer one Cisco does not list is not. Cisco lists only the
        releases it still supports, so one OLDER than every listed release is
        left undecided (`listed_from`), never called clear."""
        tree = (doc or {}).get("product_tree") or {}
        leaves: dict[str, tuple[str, str]] = {}

        def walk(node: dict, path: tuple) -> None:
            for branch in node.get("branches") or []:
                walk(branch, path + (str(branch.get("name") or ""),))
            product = node.get("product")
            if product and len(path) >= 3:
                # vendor > product family > [series >] version
                leaves[product["product_id"]] = (path[1], path[-1])

        walk(tree, ())
        for rel in tree.get("relationships") or []:
            full = (rel.get("full_product_name") or {}).get("product_id")
            for ref in (rel.get("relates_to_product_reference"), rel.get("product_reference")):
                if full and ref in leaves and full not in leaves:
                    leaves[full] = leaves[ref]

        out: dict[str, list[dict]] = {}
        for vuln in (doc or {}).get("vulnerabilities") or []:
            by_product: dict[str, set[str]] = {}
            for pid in (vuln.get("product_status") or {}).get("known_affected") or []:
                family, version = leaves.get(pid, (None, None))
                product = self._product_for(family) if family else None
                if product and version and parse(version):
                    by_product.setdefault(product, set()).add(version)
            ranges = []
            for product, versions in by_product.items():
                oldest = min(versions, key=lambda v: parse(v))
                ranges += [{"vendor": "Cisco", "product": product, "version": v,
                            "listed_from": oldest, "source": "cisco_csaf"}
                           for v in sorted(versions, key=lambda v: parse(v))]
            if vuln.get("cve") and ranges:
                out[vuln["cve"]] = ranges
        return out


class OracleSecurityCollector(RssCollector):
    """Oracle's security-alerts feed: Critical Patch Updates and Security Alerts.

    The feed carries a title and a link and nothing else - no description, and
    titles like "Critical Patch Update Advisory - July 2026" that name no
    product. One CPU covers several hundred products. So the advisory page is
    read and its "Affected Products and Versions" table decides which of the
    estate's Oracle products the advisory is about, and one item is filed per
    product: Java on 202 hosts and MySQL Server on 97 are different owners and
    different fixes.

    Read from the table, not assumed: the September 2026 monthly update lists
    GraalVM but not Java SE, and filing it against every JRE would be wrong.
    """

    # Table row -> the estate's product name(s) it concerns. The JDK row is a
    # separate product in the inventory ("Java SE Development Kit 8 Update ..."),
    # 82 hosts that "JRE" alone would miss.
    PRODUCTS = (
        (re.compile(r"\bOracle Java SE, versions?\b"), ("JRE", "Java SE Development Kit")),
        (re.compile(r"\bMySQL Server, versions?\b"), ("MySQL Server",)),
        (re.compile(r"\bMySQL Workbench, versions?\b"), ("MySQL Workbench",)),
        (re.compile(r"\bMySQL Router, versions?\b"), ("MySQL Router",)),
    )
    # Advisory pages read per run. Oracle publishes about one a month; the feed
    # goes back to 2005 and every older page has been read on an earlier run.
    PAGES = 6

    def __init__(self) -> None:
        super().__init__(
            name="Oracle security alerts",
            url="https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml",
            lane="vendor_advisory",
            vendor="Oracle",
        )

    @classmethod
    def products_in(cls, page_html: str) -> list[str]:
        text = " ".join(re.sub(r"<[^>]+>", " ", re.sub(
            r"<script.*?</script>|<style.*?</style>", " ", page_html, flags=re.S)).split())
        start = text.find("Affected Products and Versions")
        if start < 0:
            return []
        end = text.find("Risk Matrix", start)
        block = text[start:end if end > start else start + 20000]
        found: list[str] = []
        for pattern, products in cls.PRODUCTS:
            if pattern.search(block):
                found.extend(p for p in products if p not in found)
        return found

    follow_hosts = ("oracle.com",)        # the advisory pages the feed links

    def fetch(self) -> list[RawItem]:
        rows = _newest_first(parse_rss(self.get(self.url, expect="text")))[: self.PAGES]
        items: list[RawItem] = []
        read = 0
        for r in rows:
            title, link = r.get("title") or "", r.get("link")
            if not title or not link:
                continue
            try:
                products = self.products_in(self.get(self.followed(link), expect="text"))
                read += 1
            except Exception as exc:  # one unreadable page must not lose the rest
                log.warning("%s: could not read %s: %s", self.name, link, exc)
                continue
            for product in products:
                items.append(RawItem(
                    external_id=f"{(r.get('id') or link)[:250]}#{product}",
                    title=f"{title}: {product}",
                    summary=(f"Oracle lists {product} among the products this advisory "
                             "fixes. See the advisory for the affected versions."),
                    url=link,
                    published_at=parse_dt(r.get("published")),
                    cve_id=extract_cve(title),
                    extra={"vendor": self.vendor, "product": product, "origin": self.name},
                ))
        if rows and not read:
            raise CollectorError("no Oracle advisory page could be read")
        return items


class KubernetesCveCollector(Collector):
    """The official Kubernetes CVE feed. JSON, no auth."""

    name = "Kubernetes CVE feed"
    lane = "vendor_advisory"
    kind = "json"
    url = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"

    def fetch(self) -> list[RawItem]:
        payload = self.get(self.url)
        items = []
        for entry in payload.get("items", [])[:120]:
            cve_id = entry.get("id", "")
            summary = entry.get("summary") or entry.get("content_text") or ""
            items.append(
                RawItem(
                    external_id=entry.get("id") or cve_id,
                    title=f"Kubernetes: {summary[:140]}",
                    label="Kubernetes",
                    summary=summary,
                    # `url` is the project's own tracking issue - that is the
                    # vendor record. `external_url` is the cve.org entry, which
                    # is a database and is kept separately rather than being
                    # presented to an analyst as the vendor advisory.
                    url=entry.get("url") or entry.get("external_url"),
                    published_at=parse_dt(entry.get("date_published")),
                    cve_id=extract_cve(f"{cve_id} {summary}"),
                    extra={
                        "vendor": "Kubernetes",
                        "product": "Kubernetes",
                        "cve_record_url": entry.get("external_url"),
                        "status": entry.get("status"),
                        "origin": "k8s",
                    },
                )
            )
        return items


class CisaCsafCollector(Collector):
    """CISA's advisories from CISA's own CSAF repository on GitHub.

    cisa.gov's RSS (cybersecurity-advisories/all.xml) answers 403 to anything
    that is not a browser, and other feed readers report the same. Making this look like a browser would be
    getting round CISA's block, so it reads the machine-readable source CISA
    publishes for exactly this: CSAF 2.0, one JSON file per advisory, with a
    changes.csv per section, newest first. IT advisories (VA-) and OT/ICS ones
    (ICSA-, ICSMA-), every CVE each names. Not the joint AA- advisories, which
    CISA does not publish there; their exploited CVEs still arrive by KEV.

    The source keeps the name "CISA advisories", so its history and the Intel
    page's situational lane carry on."""

    name = "CISA advisories"
    lane = "situational"
    kind = "json"
    url = "https://github.com/cisagov/CSAF"
    BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files"
    SECTIONS = ("IT", "OT")
    LIMIT = 40

    def fetch(self) -> list[RawItem]:
        newest: list[tuple[str, str, str]] = []
        for section in self.SECTIONS:
            text = self.get(f"{self.BASE}/{section}/white/changes.csv", expect="text")
            for line in (text or "").splitlines():
                parts = [p.strip().strip('"') for p in line.split(",")]
                if len(parts) >= 2 and parts[0].endswith(".json"):
                    newest.append((parts[1], section, parts[0]))
        newest.sort(reverse=True)
        items, seen = [], set()
        for _when, section, path in newest:
            if len(items) >= self.LIMIT:
                break
            if path in seen:
                continue
            seen.add(path)
            try:
                doc = self.get(f"{self.BASE}/{section}/white/{path}")
            except CollectorError as exc:
                log.warning("CISA CSAF %s unavailable: %s", path, exc)
                continue
            item = self._item(doc, section, path)
            if item is not None:
                items.append(item)
        if not items and newest:
            raise CollectorError("CISA CSAF: no advisory could be read")
        return items

    def _item(self, doc: dict, section: str, path: str) -> RawItem | None:
        meta = (doc or {}).get("document") or {}
        tracking = meta.get("tracking") or {}
        aid = str(tracking.get("id") or "").strip()
        title = str(meta.get("title") or "").strip()
        if not aid or not title:
            return None
        scored = []
        for v in (doc or {}).get("vulnerabilities") or []:
            if not v.get("cve"):
                continue
            best = max(((s.get("cvss_v3") or s.get("cvss_v4") or {}) for s in v.get("scores") or []),
                       key=lambda c: c.get("baseScore") or 0, default={})
            scored.append((float(best.get("baseScore") or 0), v["cve"].upper()))
        scored.sort(reverse=True)
        cves = list(dict.fromkeys(c for _, c in scored))
        summary = next((n.get("text") for n in meta.get("notes") or []
                        if n.get("category") == "summary" and n.get("text")), "")
        page = (f"https://www.cisa.gov/news-events/ics-advisories/{aid.lower()}"
                if section == "OT" else f"{self.BASE}/{section}/white/{path}")
        return RawItem(
            external_id=aid,
            title=f"{aid}: {title}",
            label=aid,
            summary=summary[:2000] or f"{aid}: {title} ({len(cves)} CVE(s))",
            url=page,
            published_at=parse_dt(tracking.get("initial_release_date")),
            cve_id=cves[0] if cves else None,
            extra={"cves": cves[:20], "cisa_advisory_id": aid, "origin": "cisa_csaf"},
        )


# ---------------------------------------------------------------- registry
# Vendor PSIRT feeds sit on vendor_advisory. News sits on general_news, which
# is the only other lane allowed to drop. National-CERT style feeds sit on
# situational, which never drops at all.

FEEDS: list[dict] = [
    {
        "name": "Jenkins security advisories",
        "url": "https://www.jenkins.io/security/advisories/rss.xml",
        "lane": "vendor_advisory",
        "vendor": "Jenkins",
        "product": "Jenkins",
    },
    {
        # The reports feed, not this one, was wired first - and it is an
        # ARCHIVE of long-form research, not a feed. Twenty items, the newest
        # dated May 2025, none carrying a CVE: on a board headed "situational"
        # that reads as an agency that has gone quiet, when the truth was that
        # we were reading the wrong URL. NCSC publishes daily; `all` is what it
        # actually puts out - news, guidance, blog posts and those same
        # reports.
        "name": "NCSC UK",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "lane": "situational",
        "vendor": None,
        "product": None,
    },
    {
        # Keep desktop stable-channel security posts from the shared blog.
        "name": "Chrome Releases",
        # The same Blogger feed, asked for where it now lives. The old address
        # chromereleases.googleblog.com/feeds/posts/default answers with a 302
        # to PLAIN-HTTP feeds.feedburner.com, which the fetcher refuses (no
        # downgrade from https), so the source failed and every new Chrome CVE
        # lost its fixed version: 548 of 647 beyond-KEV disagreements that day.
        # Feedburner serves the identical Atom over https.
        "url": "https://feeds.feedburner.com/GoogleChromeReleases",
        "lane": "vendor_advisory",
        "vendor": "Google",
        "product": "Chrome",
        "limit": 40,
        # MEASURED against the live feed, not guessed. Of the nine desktop
        # posts in a 25-item window, only "Stable Channel Update for Desktop"
        # carries CVE ids; Beta, Dev, Early Stable and Extended Stable announce
        # a version bump and name no vulnerability. Keeping them would file
        # CVE-less vendor advisories against 1,051 Chrome hosts.
        "title_contains": ("stable channel update for desktop",),
    },
    # ---- Whole-company PSIRT feeds, cut down to what the estate runs. Product
    # names on the right are the inventory's own strings (see RssCollector).
    {
        # Public RSS; the openVuln API is the richer source but needs a
        # Cisco.com account and OAuth2. 50 newest advisories.
        "name": "Cisco Security Advisories",
        "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
        "lane": "vendor_advisory",
        "vendor": "Cisco",
        "product": None,
        # Severity and CVEs from each kept advisory's CSAF file (_add_cisco_csaf).
        "cisco_csaf": True,
        "products": (
            {"match": ("secure client", "anyconnect"),
             "product": "Cisco Secure Client - AnyConnect VPN"},      # 436 hosts
            {"match": ("webex",), "product": "Webex"},
            {"match": ("adaptive security appliance",),
             "product": "Adaptive Security Appliance"},
            {"match": ("adaptive security device manager", "asdm"),
             "product": "Cisco ASDM-IDM Launcher"},
        ),
    },
    {
        "name": "Palo Alto Networks security advisories",
        "url": "https://security.paloaltonetworks.com/rss.xml",
        "lane": "vendor_advisory",
        "vendor": "Palo Alto Networks",
        "product": None,
        # The client only. PAN-OS GlobalProtect portal/gateway advisories are
        # about firewalls, which the software inventory does not hold.
        "products": ({"match": ("globalprotect app",), "product": "GlobalProtect App"},),
    },
    {
        # The PSIRT site is a script-rendered page; this is the feed its own
        # code links to. Not in date order - see _newest_first.
        "name": "SonicWall PSIRT",
        "url": "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml",
        "lane": "vendor_advisory",
        "vendor": "SonicWall Inc.",
        "product": None,
        "products": (
            # The estate's 29 NetExtender installs are the Windows client; a
            # Linux-client advisory filed against them would be wrong by
            # construction, not merely noisy.
            {"match": ("netextender",), "exclude": ("linux",),
             "product": "SonicWall NetExtender"},
        ),
    },
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "lane": "general_news",
        "vendor": None,
        "product": None,
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "lane": "general_news",
        "vendor": None,
        "product": None,
    },
]


# The vendors' OWN security feeds, as the Intel page's "Vendor advisories for
# kit we run" block reads them. Microsoft, NVD and the Linux distributions are
# vendor_advisory too, but publish hundreds a month and have their own views.
VENDOR_PSIRT_SOURCES = tuple(
    [f["name"] for f in FEEDS if f["lane"] == "vendor_advisory"] + ["Oracle security alerts"])


def rss_collectors() -> list[Collector]:
    return ([RssCollector(**cfg) for cfg in FEEDS]
            + [OracleSecurityCollector(), CisaCsafCollector()])
