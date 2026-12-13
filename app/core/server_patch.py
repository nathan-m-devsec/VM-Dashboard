"""Server patch state from ManageEngine, for the pages on this side of the app.

ManageEngine (vm/manage_engine.py) is Cloud Ops' patch tool for servers. Its pull
lands in the VM cache like every other vendor source; this module answers the
three questions the threat-intel pages ask of it:

  - "Is the fix for this CVE missing on our servers?" -- for Patch Tuesday's
    zero-days, the tracked events and the article check. ManageEngine's data
    carries no CVE ids, so a CVE is looked up through its own API (which patch
    fixes it), one call per CVE, and the servers lacking that patch are found
    in the cached pull. Looked up once a day in the refresh for the CVEs the
    pages show (refresh_watch); the article check looks up its own on demand.
  - Which servers lack a month's Microsoft KBs (Patch Tuesday's ManageEngine vs
    Rapid7 comparison) -- by KB, from the cached pull, no API call.

DISPLAY ONLY. Nothing here feeds the board's verdicts,
findings, KEV figures or accuracy: Rapid7 stays the judge of what is
vulnerable, and ManageEngine is shown beside it.

Hostnames stay out of anything sent to the AI: this module is never called on
an AI path.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

# The Patch Tuesday months whose zero-days are looked up: the last two releases.
WATCH_DAYS = 70
# Lookups kept after their CVE leaves the watch list, so an article check
# repeated in the same week reads rather than asks again.
KEEP_DAYS = 30


def _vm():
    from app.core.brief_facts import _vm as vm

    cache, _ = vm()
    import manage_engine  # noqa: E402 - vm/ is on sys.path after _vm()

    return cache, manage_engine


def load() -> tuple[str | None, dict | None]:
    """(fetched_at, {"systems": [...], "patches": {resource_id: [...]}}), or
    (None, None) before the first ManageEngine refresh."""
    cache, me = _vm()
    at, data = cache.load(me.CACHE_KEY)
    if not data:
        return None, None
    _, patches = cache.load(me.CACHE_KEY + "_patches")
    return at, {**data, "patches": patches or {}}


def _norm(cves) -> list[str]:
    out = []
    for c in cves or []:
        c = str(c or "").strip().upper()
        if c.startswith("CVE-") and c not in out:
            out.append(c)
    return out


def for_cves(cves, *, live: bool = False) -> dict:
    """{"at": ManageEngine pull time, "by_cve": {cve: answer}} for these CVEs.

    `live` looks up any CVE not checked in the last 20 hours (the article check,
    a person waiting on it); without it only stored answers are read, which is
    what a page view does. An answer: servers missing a fixing patch, their
    names (at most 60), the KBs, whether ManageEngine knows a patch at all.
    """
    cves = _norm(cves)
    if not cves:
        return {"at": None, "by_cve": {}}
    cache, me = _vm()
    _, lookups = cache.load(me.CVE_CACHE_KEY)
    lookups = lookups or {}
    if live:
        at, data = load()
        if data is None:
            return {"at": None, "by_cve": {}, "problem": "ManageEngine has not been pulled yet."}
        if not me.available():
            answers, _, _ = me.resolve_cves(cves, data, lookups, live=False)
            return {"at": at, "by_cve": answers, "problem": "ManageEngine credentials are not set up."}
        answers, looked, problem = me.resolve_cves(cves, data, lookups, live=True, limit=20)
        if looked:
            cache.save(me.CVE_CACHE_KEY, lookups)
        return {"at": at, "by_cve": answers, **({"problem": problem} if problem else {})}
    at, _ = cache.stat(me.CACHE_KEY)
    return {"at": at if lookups else None,
            "by_cve": {c: lookups[c]["answer"] for c in cves if (lookups.get(c) or {}).get("answer")}}


def watch_list(session: Session, now=None) -> list[str]:
    """The CVEs the pages show a server count for: the recent Patch Tuesday
    months' exploited and publicly disclosed CVEs, and every open tracked
    event's CVE anchors."""
    from app.models import PatchTuesdayMonth, TrackedAnchor, TrackedEvent

    from app.core.patch_tuesday import _utcnow

    now = now or _utcnow()
    out: list[str] = []
    for m in session.execute(select(PatchTuesdayMonth).where(
            PatchTuesdayMonth.released_at >= now - timedelta(days=WATCH_DAYS))).scalars():
        out += [r["cve"] for r in (m.data or {}).get("rows") or [] if r.get("exploited") or r.get("disclosed")]
    out += [v for (v,) in session.execute(
        select(TrackedAnchor.value).join(TrackedEvent, TrackedEvent.id == TrackedAnchor.event_id)
        .where(TrackedAnchor.kind == "cve", TrackedEvent.status != "closed"))]
    return _norm(out)


def refresh_watch(session: Session) -> dict:
    """Look up today's watch list against the fresh pull and store the answers.
    Called by the refresh straight after the ManageEngine stage."""
    cache, me = _vm()
    at, data = load()
    if data is None:
        return {"looked_up": 0, "problem": "no ManageEngine pull"}
    cves = watch_list(session)
    _, lookups = cache.load(me.CVE_CACHE_KEY)
    lookups = lookups or {}
    answers, looked, problem = me.resolve_cves(cves, data, lookups, live=True)
    # Answers for CVEs off the list are recomputed too (resolve_cves above only
    # covers the list); older than KEEP_DAYS they are dropped.
    from datetime import datetime, timezone

    cutoff = datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)
    keep = {}
    for c, v in lookups.items():
        try:
            fresh = datetime.fromisoformat(v.get("at")) >= cutoff
        except (TypeError, ValueError):
            fresh = False
        if c in cves or fresh:
            keep[c] = v
    rest = [c for c in keep if c not in cves]
    me.resolve_cves(rest, data, keep, live=False)
    cache.save(me.CVE_CACHE_KEY, keep)
    return {"looked_up": looked, "watched": len(cves), "answered": len(answers), "problem": problem}


def by_kbs(data: dict | None, kbs) -> list[tuple[dict, list[dict]]]:
    """Servers lacking any of these KBs, from a loaded pull."""
    if not data:
        return []
    _, me = _vm()
    return me.hosts_missing(data, kbs=kbs)
