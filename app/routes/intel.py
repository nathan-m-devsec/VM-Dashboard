"""/api/intel - threat intelligence that carries no CVE.

Three lanes collect it. Two of them had nowhere to show an item individually:
`situational` (CISA, NCSC, leak-site activity) had one row on the wall's caught
tile, and `general_news` had a number on the Intake page. 253 and 40 items
respectively, visible only as counts.

That mattered once the gates started raising them. `situational` now actions on
active exploitation and `general_news` can see the estate, so items like
"Critical Gitea RCE Actively Exploited" and "Attackers Exploit Two SonicWall SMA
1000 Zero-Days" were correctly marked urgent - and then displayed nowhere. All
fifteen actioned general-news items had `in_queue=0`.

There was a perverse edge as well: an item that got RESCUED left the Intake
dropped list, which was the one place it could be seen one row at a time. On the
old surfaces, rescuing an item could make it less visible. That is why the
dropped block below lives on this page rather than only on Intake.

No CVE column, deliberately. Everything here is the material a CVE-keyed
pipeline cannot reach: KEV and EPSS both need a CVE id and the asset-match gate
needs a resolved product, so a zero-day satisfies none of them.

BOTH FILTERS ARE APPLIED HERE RATHER THAN IN THE BROWSER, and the order they
run in is the whole point. Each block is capped, so filtering the returned rows
client-side would filter what survived the cap: "Acme only" would report three
items on a day with fifteen, because the cap ran first and threw twelve away.
Range, then relevance, then the cap - and the counts say what each step
removed, so a filtered page never quietly claims to be the whole picture.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.lanes import LANES
from app.core.matching import shorten
from app.core.timerange import TIME_RANGES, resolve, within
from app.db import get_session
from app.models import (AiPackageMention, Cve, Disposition, Item, ItemDisposition,
                        KevEntry, Source)

router = APIRouter()

# The lanes that carry intel with no CVE of its own.
#
# malicious_package belongs here by this page's own charter and was missing only
# because the tuple predates the lane. Every malware advisory arrives without a
# CVE (100 of 100 on the day it was wired in), so KEV, EPSS and the asset-match
# gate all structurally cannot reach it -- which is the exact definition this
# page was built for.
#
# It adds nothing to the `dropped` block below, which names general_news
# explicitly: the ~100 packages a day that nobody here pulls stay on Intake,
# where "we checked them and pull none" is the whole message. What arrives here
# is only the matches.
INTEL_LANES = ("situational", "general_news", "malicious_package")

# Pull the evidence back out of the gate's reason string. The gates write these
# by hand - "Reported as being exploited now - matched 'zero-day'" and
# "Relevance 0.85 - carries CVE-..., leveraged in attacks, estate runs Citrix" -
# so a reader can see WHY a row is here without opening the item.
MATCHED_PHRASE = re.compile(r"matched '([^']+)'")
# "We pull 2 package(s) matching this malicious package: @types/lodash, lodash"
# -> the package names. Without this the row arrived with no chips at all: the
# one row on the page whose evidence is a concrete list of things we ship was
# the only one that could not say what they were.
WE_PULL = re.compile(r"We pull \d+ package\(s\)[^:]*:\s*(.+)$", re.M)
# Both stop at a SENTENCE end ("Citrix. No CVE...") as well as a comma. The
# vendor class has to allow "." for names like Node.js, and without the sentence
# stop the lazy match ran on to the end of the reason: the chip read "estate runs
# Citrix. No CVE required and none assumed". Measured over the 77 live reasons:
# 5 chips over-captured like that, and 2 more never matched at all -- the text
# after the vendor contained a character outside the class, so the group could
# not reach a comma or the end, and the row silently lost its chip.
# NAMES_VENDOR shared the shape but not the bug (0 of 160 changed); it gets the
# same stop so the two cannot drift apart again.
ESTATE_RUNS = re.compile(r"estate runs ([A-Za-z0-9 .&+-]+?)(?:,|\.\s|\.?$)")
NAMES_VENDOR = re.compile(r"names ([A-Za-z0-9 .&+-]+?)(?:,| \(|\.\s|\.?$)")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _why(reason: str | None) -> list[str]:
    """The specific evidence, as short chips. Empty when the gate said nothing."""
    text = reason or ""
    out: list[str] = []
    pulled = WE_PULL.search(text)
    if pulled:
        # The names, not the sentence. Each is its own chip so a long list
        # truncates at the chip boundary rather than mid-package-name.
        out.extend(n.strip() for n in pulled.group(1).split(",") if n.strip())
    phrase = MATCHED_PHRASE.search(text)
    if phrase:
        out.append(phrase.group(1))
    for pattern, prefix in ((ESTATE_RUNS, "estate runs "), (NAMES_VENDOR, "names ")):
        hit = pattern.search(text)
        if hit:
            out.append(prefix + hit.group(1).strip())
    # The exploitation phrases the news gate lists bare, after the score.
    for term in ("actively exploited", "exploited in the wild", "zero-day",
                 "leveraged in attacks", "exploited to take over",
                 "emergency directive", "known exploited", "supply chain",
                 "ransomware", "breach", "compromise"):
        if term in text.lower() and term not in out:
            out.append(term)
    return out[:4]


def _is_org(reason: str | None) -> bool:
    """Does this row have anything to do with US, or is it just news?

    Both gates write the connection into their reason - "estate runs Citrix"
    when a vendor we run is named, "names Okta" when a sub-processor is. Read
    back rather than recomputed, so the page cannot disagree with the gate that
    made the decision.
    """
    text = reason or ""
    # "We pull " is the malicious-package gate's phrasing. Without it the most
    # estate-specific row the board can produce -- a package we actually ship,
    # found in a malware feed -- read as "just news": it sorted below a story
    # that merely mentions a vendor we run, and the "Acme only" filter hid it
    # outright.
    return ("estate runs " in text or "names " in text
            or "We pull " in text)


def clean_intel(text: str | None) -> str:
    """A summary without the Markdown headings some feeds lead with ("## Source:
    ...") or NVD's kernel opener, which read as noise once cut to a line."""
    t = re.sub(r"(?m)^\s*#{1,6}\s*[^\n]*$", " ", str(text or ""))
    t = re.sub(r"In the Linux kernel, the following vulnerability has been resolved:\s*", "", t,
               flags=re.IGNORECASE)
    t = re.sub(r"[`*_]{1,3}", "", t).strip()
    return t or str(text or "")


def _row(item: Item, disp: ItemDisposition, source: Source) -> dict:
    return {
        "item_id": item.id,
        "title": item.title,
        "url": _page_url(item.url),
        "summary": shorten(clean_intel(item.summary), 280),
        "source": source.name,
        "lane": LANES[disp.lane].label if disp.lane in LANES else disp.lane,
        "lane_key": disp.lane,
        "published_at": item.published_at,
        "score": disp.score,
        "reason": disp.reason,
        "why": _why(disp.reason),
        "org": _is_org(disp.reason),
        # Carried but never the headline: an item here may happen to name a CVE,
        # and that is not what puts it on this page.
        "cve_id": item.cve_id,
        "reinstated": disp.reinstated_at is not None,
    }


def _all_rows(session: Session, dispositions: tuple[str, ...],
              lanes: tuple[str, ...] = INTEL_LANES) -> list[dict]:
    """Every row in these lanes, worst first, before any filter or cap.

    Deliberately unbounded in SQL. The two lanes hold a few hundred rows
    between them, and holding all of them is what lets the range and relevance
    filters run BEFORE the cap instead of after it. Capping in SQL also broke
    the relevant-first ordering, which is applied here: a relevant row ranked
    below the cap on score alone would have been discarded before it could sort
    to the top. That has not bitten yet only because the gates happen to score
    relevant rows higher - a coincidence, not a guarantee.
    """
    rows = session.execute(
        select(Item, ItemDisposition, Source)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .join(Source, Source.id == Item.source_id)
        .where(
            ItemDisposition.lane.in_(lanes),
            ItemDisposition.disposition.in_(dispositions),
        )
        .order_by(ItemDisposition.score.desc(), Item.published_at.desc())
    ).all()
    out = [_row(item, disp, source) for item, disp, source in rows]
    _ai_packages(session, out)
    # Org-relevant first, then by what the gate scored it. Sorting on the flag
    # rather than leaning on score alone keeps the ordering explicit: an item
    # naming something this estate runs is above one that does not, whatever
    # the two happened to score.
    out.sort(key=lambda r: (not r["org"], -(r["score"] or 0)))
    return out


def _ai_packages(session: Session, rows: list[dict]) -> None:
    """The packages the AI read out of each news item (
    app/core/package_news.py), so a story about a malicious npm package says
    on the page which package and whether we pull it. One query for the lot;
    the full rows -- quote, projects, versions -- are on Software -> Malicious
    versions, which the page links to."""
    ids = [r["item_id"] for r in rows]
    found: dict[int, list] = {}
    for start in range(0, len(ids), 900):         # SQLite's bound-parameter limit
        for m in session.execute(select(AiPackageMention).where(
                AiPackageMention.item_id.in_(ids[start:start + 900]))).scalars():
            found.setdefault(m.item_id, []).append(
                {"package": m.package, "registry": m.registry, "claim": m.claim,
                 "status": m.status, "confirmed_by": m.confirmed_by})
    for r in rows:
        r["ai_packages"] = sorted(found.get(r["item_id"], []),
                                  key=lambda p: (p["status"] != "pulled", p["package"]))


# ------------------------------------------------- vendor advisories
# The vendor's own advisories for products the estate runs -- Cisco, Palo Alto,
# SonicWall, Oracle, Chrome, Jenkins. Filed on Intake they go unnoticed: a batch
# of Cisco Nexus / NX-OS / APIC advisories, three of them remote code execution
# on switches the estate runs, can sit there unseen ("Cisco advisories often go
# under the radar").
#
# EXPLOITATION FIRST, like the rest of this page.
# The first cut ranked on severity and coloured CVSS-derived labels, which
# broke the page's own rule -- "Critical" is a rating and every feed is full of
# them -- and mixed four different sources of "severity". Now an advisory is
# flagged only when one of its CVEs is on CISA KEV or VulnCheck KEV, rows run
# exploited first then newest, and the vendor's own rating is shown as theirs,
# in plain text.
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TITLE_SEVERITY = re.compile(r"\(Severity:\s*([A-Za-z]+)\)", re.I)
RATING_WORDS = ("critical", "high", "medium", "low")
MATCHES_HOSTS = re.compile(r"Matches (\d+) host")
DECLARED = re.compile(r"Names (.+?) \(")
# "has been updated to 155.0.8059.39" on a point release; a new major version
# says "Chrome 153.0.8010.36 (Linux)" instead, and five of those kept Google's
# own title.
CHROME_VERSION = re.compile(r"(?:updated to|Chrome) (\d+\.\d+\.\d+\.\d+)")
# Blogger's comments feed, which an older Atom parser took as the item's link.
# Shown unlinked rather than linked to a feed of comments; items
# collected again get the post's own link.
_COMMENTS_FEED = re.compile(r"^https?://[^/]+\.blogspot\.com/feeds/|^https?://[^/]+/feeds/\d+/comments/")


def _page_url(url: str | None) -> str | None:
    return None if url and _COMMENTS_FEED.search(url) else url
SONICWALL_CVSS = re.compile(r"CVSS Score:\s*(\d{1,2}(?:\.\d)?)", re.I)


def _band(score: float) -> str:
    return ("Critical" if score >= 9 else "High" if score >= 7
            else "Medium" if score >= 4 else "Low")


def _vendor_rating(source: str, item: Item, cvss: float | None) -> str | None:
    """The vendor's own word for it, credited to the vendor. None when the
    vendor publishes no rating in what we collect."""
    text = f"{item.title} {item.summary or ''}"
    if source.startswith("Cisco") and cvss is not None:
        return f"Cisco rates: {_band(cvss)} (CVSS {cvss})"
    if source.startswith("Palo Alto"):
        m = TITLE_SEVERITY.search(item.title or "")
        return f"Palo Alto rates: {m.group(1).title()}" if m else None
    if source.startswith("Chrome"):
        found = [w for w in RATING_WORDS if re.search(rf"\b{w}\b", text, re.I)]
        return f"Google rates its worst fix: {found[0].title()}" if found else None
    if source.startswith("SonicWall"):
        scores = [float(x) for x in SONICWALL_CVSS.findall(text) if float(x) <= 10]
        return f"SonicWall CVSS {max(scores)}" if scores else None
    return None


def _display_title(source: str, item: Item, cve_count: int) -> str:
    """Google titles every Chrome release "Stable Channel Update for Desktop",
    which says nothing. The version and the number of fixes say what it is."""
    if source.startswith("Chrome"):
        m = CHROME_VERSION.search(item.summary or "")
        if m:
            fixes = f"{cve_count} security fix{'' if cve_count == 1 else 'es'}" if cve_count else "security update"
            return f"Google Chrome {m.group(1)}: {fixes}"
    return item.title


def _vendor_rows(session: Session) -> list[dict]:
    from app.collectors.psirt_rss import VENDOR_PSIRT_SOURCES

    rows = session.execute(
        select(Item, ItemDisposition, Source, Cve.cvss_score)
        .join(ItemDisposition, ItemDisposition.item_id == Item.id)
        .join(Source, Source.id == Item.source_id)
        .outerjoin(Cve, Cve.cve_id == Item.cve_id)
        .where(ItemDisposition.lane == "vendor_advisory",
               ItemDisposition.disposition.in_((Disposition.ACTIONED.value,
                                                Disposition.FILED.value)),
               Source.name.in_(VENDOR_PSIRT_SOURCES))
    ).all()
    # Every CVE an advisory covers: the ones linked to it at collection (all of
    # a Cisco bundle's), plus any its own text names.
    urls = [item.url for item, *_ in rows if item.url]
    by_url: dict[str, set] = {}
    worst_by_url: dict[str, float] = {}
    if urls:
        for cve_id, url, score in session.execute(
                select(Cve.cve_id, Cve.advisory_url, Cve.cvss_score)
                .where(Cve.advisory_url.in_(urls))).all():
            by_url.setdefault(url, set()).add(cve_id.upper())
            if score is not None:
                worst_by_url[url] = max(score, worst_by_url.get(url, 0.0))
    kev = {c.upper(): src for c, src in session.execute(
        select(KevEntry.cve_id, KevEntry.source)).all()}
    out = []
    for item, disp, source, cvss in rows:
        cves = (by_url.get(item.url or "", set())
                | {c.upper() for c in CVE_RE.findall(f"{item.title} {item.summary or ''}")}
                | ({item.cve_id.upper()} if item.cve_id else set()))
        exploited = [{"cve": c, "list": "CISA KEV" if kev[c] == "cisa" else "VulnCheck KEV"}
                     for c in sorted(cves) if c in kev]
        reason = disp.reason or ""
        hosts = MATCHES_HOSTS.search(reason)
        declared = DECLARED.search(reason)
        r = _row(item, disp, source)
        r.update({
            # The vendor-advisory gate keeps only what we run or have declared.
            "org": True,
            "title": _display_title(source.name, item, len(cves)),
            "vendor_title": item.title,
            "exploited": exploited,
            "cve_count": len(cves),
            # The worst score of every CVE linked to the advisory, not just the
            # one the item is keyed by: items collected before the CSAF lookup
            # existed are keyed by none, or by whichever CVE their text named
            # first (a bundle read "High 8.8" when its worst was 9.8).
            "vendor_rating": _vendor_rating(
                source.name, item,
                max((s for s in (cvss, worst_by_url.get(item.url or "")) if s is not None),
                    default=None)),
            "why": ([f"{int(hosts.group(1)):,} of our hosts"] if hosts else [])
                   + ([f"declared kit: {declared.group(1)}"] if declared else []),
        })
        out.append(r)
    out.sort(key=lambda r: (not r["exploited"],
                            -(r["published_at"].timestamp() if r["published_at"] else 0)))
    return out


class Block:
    """One block of the page, and an honest account of what it is not showing.

    `total` is everything in the lane, `matched` is what survived the range,
    `shown` is what survived the relevance filter and the cap. A reader can
    tell which control hid something, which is the difference between a filter
    and a page that has quietly gone blind.
    """

    def __init__(self, rows: list[dict], since: str, org_only: bool,
                 limit: int | None):
        self.total = len(rows)
        in_range = [r for r in rows if within(r["published_at"], since)]
        self.matched = len(in_range)
        relevant = [r for r in in_range if r["org"]] if org_only else in_range
        self.relevant = len(relevant)
        # Every row that passed the filters, before the cap: what the counts
        # are taken from (they used to count the capped list, so
        # "40 raised" was the display cap, not the 51 there were).
        self.all = relevant
        # None means no cap -- the reader asked for everything.
        self.rows = relevant if limit is None else relevant[:limit]

    @property
    def hidden_by_range(self) -> int:
        return self.total - self.matched

    @property
    def hidden_by_org(self) -> int:
        return self.matched - self.relevant

    @property
    def hidden_by_cap(self) -> int:
        return self.relevant - len(self.rows)


@router.get("/api/intel")
def intel(
    session: Session = Depends(get_session),
    since: str | None = Query(None),
    org: str | None = Query(None),
    limit: int | None = Query(None),
) -> dict:
    """Three blocks, worst first.

    `exploited` is what the gates raised: something reported as being used
    against people now - including a malicious package we actually pull, which
    is exploitation of the dependency tree rather than of a host. `watching` is
    everything else the lanes kept.

    `dropped` is general news only, and that is a narrower rule than "the lanes
    that may drop" now that malicious_package also drops. A dropped news story
    belongs next to what the same lane kept, because the judgement was editorial
    and a reader may disagree with it. A dropped malicious package is not a
    judgement about the item at all - it is "nothing here pulls this" - so it
    belongs in Intake as part of the day's count, not in a reading list.

    `since` defaults to all time. The PAGE opens on today and says so, but
    an unparameterised call to this endpoint must not silently answer for a
    day - the wall and the caught tile read it too, and a default window there
    would hide exploitation the moment a story aged out.
    """
    key = resolve(since, "all")
    org_only = org in ("only", "1", "true", "yes")

    # The caps keep the first paint quick; they are not a judgement that the
    # rest does not matter. `limit=0` lifts them for a reader who asked to see
    # everything -- which is what "All time" means when they click it.
    # isinstance, not `is not None`: these tests call intel(session) directly
    # rather than over HTTP, so FastAPI never resolves the default and `limit`
    # arrives as the Query object itself. `since` and `org` survive that because
    # one is passed to resolve() and the other is a membership test; a numeric
    # comparison does not, and threw TypeError on every direct call.
    uncapped = isinstance(limit, int) and limit <= 0
    # Same guard: only an actual int may override a block's default cap.
    override = limit if (isinstance(limit, int) and limit > 0) else None
    cap = (lambda n: None if uncapped else (override or n))

    exploited = Block(_all_rows(session, (Disposition.ACTIONED.value,)),
                      key, org_only, limit=cap(40))
    watching = Block(_all_rows(session, (Disposition.FILED.value,)),
                     key, org_only, limit=cap(60))

    # Only items NO lane kept. One the watchlist filed is not a dropped item,
    # it is a filed item that general news happened to score low.
    kept = set(
        session.execute(
            select(ItemDisposition.item_id).where(
                ItemDisposition.disposition != Disposition.DROPPED.value
            )
        ).scalars()
    )
    dropped = Block(
        [r for r in _all_rows(session, (Disposition.DROPPED.value,),
                              lanes=("general_news",))
         if r["item_id"] not in kept],
        key, org_only, limit=cap(40),
    )

    vendor = Block(_vendor_rows(session), key, org_only, limit=cap(40))

    blocks = {"exploited": exploited, "watching": watching, "dropped": dropped,
              "vendor": vendor}
    # When the feeds last ran: "nothing exploited today" on a
    # day nothing was collected is not a finding, and the page must say which.
    collected = session.execute(
        select(func.max(Source.last_run_at)).where(Source.enabled.is_(True))
    ).scalar()
    return {
        "generated_at": _utcnow(),
        "collected_at": collected.isoformat() if collected else None,
        "since": key,
        "ranges": list(TIME_RANGES),
        "org_only": org_only,
        "exploited": exploited.rows,
        "watching": watching.rows,
        "dropped": dropped.rows,
        "vendor": vendor.rows,
        # Counts are of everything the range and org filter let through, not
        # of the rows sent; "shown" says how many of each the page lists.
        "counts": {
            "vendor": vendor.relevant,
            "vendor_exploited": sum(1 for r in vendor.all if r["exploited"]),
            "exploited": exploited.relevant,
            "watching": watching.relevant,
            "dropped": dropped.relevant,
            "exploited_org": sum(1 for r in exploited.all if r["org"]),
            "org": sum(1 for r in exploited.all + watching.all if r["org"]),
        },
        "shown": {name: len(b.rows) for name, b in blocks.items()},
        # What each control removed, per block, so no filter can hide something
        # without saying how much.
        "hidden": {
            name: {"range": b.hidden_by_range, "org": b.hidden_by_org,
                   "cap": b.hidden_by_cap, "total": b.total}
            for name, b in blocks.items()
        },
    }


@router.get("/api/intel/crowdstrike-actors")
def crowdstrike_actors() -> dict:
    """The threat actors CrowdStrike says target the UK or Ireland, or the
    industries nearest the organisation's own (crowdstrike.NEAR_INDUSTRIES)
    first, then by last activity.
    Names, links, dates and tags only: CrowdStrike's own descriptions are
    licensed content and are never stored (vm/crowdstrike.py fetch_intel)."""
    from app.core.brief_facts import _vm

    cache, _ = _vm()
    import crowdstrike  # noqa: E402 - vm/ is on sys.path after _vm()

    at, data = cache.load(crowdstrike.INTEL_KEY)
    actors = list((data or {}).get("actors") or [])
    # Near and active first; within each group, most recently active first
    # (two stable sorts: the second keeps the first's order inside its groups).
    actors.sort(key=lambda a: a.get("last_activity") or "", reverse=True)
    actors.sort(key=lambda a: (not a.get("near"), not a.get("active")))
    return {"fetched_at": at, "connected": crowdstrike.available(), "actors": actors,
            "near": sum(1 for a in actors if a.get("near")),
            "reports": len((data or {}).get("reports") or []),
            "days": (data or {}).get("days")}
