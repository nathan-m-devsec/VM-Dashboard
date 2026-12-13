"""Raising to: who an issue goes to, by area and level.

WHY. Knowing who to raise something to tends to live in people's heads:
Workplace IT zero-days and big issues to a ticket or to Service Desk Lead or Endpoint On-Call,
anything else Workplace IT to Workplace IT Queue, Cloud Ops to Cloud Operations On-Call, DemoApp to
Application Owner or Application On-Call. A routing like that is never complete, so the matrix has
to change as easily as it is read: areas, levels and who to raise to are all
edited on the page, nothing in code.

THE MATRIX is one JSON document (RaisingVersion.data), saved whole:

  levels  most serious first. Each may carry rules that suggest it: on KEV
          (known exploited), CVSS at or above a score, or a zero-day in the
          news. The last level is the catch-all ("Anything else").
  areas   Workplace IT, Cloud Ops, DemoApp... Each may say which hosts are
          its own: hostname patterns ("DEMOAPP-*") and planes (corporate, product).
          Patterns are checked before planes, so a DemoApp server on the
          product plane is DemoApp, not Cloud Ops.
  cells   area -> level -> who: a list of people and/or "raise a ticket",
          "any" of them or "all" of them, and a note. Level "*" is "every
          level" (Cloud Ops: Cloud Operations On-Call whatever it is).

THE LOOKUP ("who do I raise this to?") suggests; the analyst confirms. Given a
CVE, the level is the first whose rules it meets, and the areas are those of
its affected hosts (the CVE lookup's own host list, both planes, Rapid7's
included), with counts. Given hostnames, their areas. Either can be changed
on the page. Nothing is ever sent to anyone: names only.

Every save is a new version with a one-line summary of what changed, and a
save based on an older version than the newest is refused (two people editing
at once must not silently undo each other).
"""
from __future__ import annotations

import fnmatch
import re
from collections import Counter

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.identity import display_name
from app.models import Asset, Cve, Item, ItemCve, KevEntry, RaisingVersion, Source

MAX_AREAS = 40
MAX_LEVELS = 8
MAX_TARGETS = 12
MAX_PATTERNS = 20
MAX_NAME = 80
MAX_NOTE = 500
PLANES = ("corporate", "product")
NEWS_LANES = ("general_news", "situational")
ZERO_DAY = re.compile(r"zero[- ]?day|0[- ]?day|actively exploited|exploited in the wild", re.I)
_SLUG = re.compile(r"[^a-z0-9]+")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")

# The starting matrix, an example to edit. Shown until the first save; saving
# makes it version 1.
DEFAULT = {
    "levels": [
        {"id": "big", "name": "Zero-day / big issue",
         "rules": {"kev": True, "cvss_min": 9.0, "zero_day_news": True}},
        {"id": "other", "name": "Anything else", "rules": {}},
    ],
    "areas": [
        {"id": "workplace-it", "name": "Workplace IT", "note": "",
         "match": {"planes": ["corporate"], "hosts": []}},
        {"id": "cloudops", "name": "Cloud Ops", "note": "", "match": {"planes": ["product"], "hosts": []}},
        {"id": "demoapp", "name": "DemoApp", "note": "",
         "match": {"planes": [], "hosts": ["DEMOAPP-*", "*.DEMOAPP*"]}},
    ],
    "cells": {
        "workplace-it": {
            "big": {"to": [{"kind": "ticket", "name": "Raise a ticket"},
                           {"kind": "person", "name": "Service Desk Lead"},
                           {"kind": "person", "name": "Endpoint On-Call"}], "how": "any", "note": ""},
            "other": {"to": [{"kind": "person", "name": "Workplace IT Queue"}], "how": "any", "note": ""},
        },
        "cloudops": {"*": {"to": [{"kind": "person", "name": "Cloud Operations On-Call"}], "how": "any", "note": ""}},
        "demoapp": {"*": {"to": [{"kind": "person", "name": "Application Owner"},
                                    {"kind": "person", "name": "Application On-Call"}], "how": "any", "note": ""}},
    },
}


class RaisingError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _who() -> str:
    from app.core.identity import current_user

    return current_user()


def _text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _slug(name: str, taken: set[str]) -> str:
    base = _SLUG.sub("-", name.lower()).strip("-")[:30] or "x"
    slug, n = base, 2
    while slug in taken:
        slug, n = f"{base}-{n}", n + 1
    return slug


# ---------------------------------------------------------------- reading


def latest(session: Session) -> RaisingVersion | None:
    return session.execute(select(RaisingVersion).order_by(RaisingVersion.id.desc())).scalars().first()


def current(session: Session) -> dict:
    """The matrix now: the newest version, or the starting one before any save."""
    row = latest(session)
    return {"version": row.id if row else 0, "saved_at": row.saved_at.isoformat() if row else None,
            "saved_by": display_name(row.saved_by) if row else None, "matrix": row.data if row else DEFAULT}


def history(session: Session, limit: int = 50) -> list[dict]:
    rows = session.execute(select(RaisingVersion).order_by(RaisingVersion.id.desc()).limit(limit)).scalars()
    return [{"version": r.id, "saved_at": r.saved_at.isoformat(), "saved_by": display_name(r.saved_by),
             "summary": r.summary} for r in rows]


# ---------------------------------------------------------------- saving


def clean(matrix) -> dict:
    """The matrix as it may be stored: known keys only, names trimmed, ids
    made unique, cells only for areas and levels that exist. Refuses a
    matrix with nothing in it, rather than storing an empty one."""
    if not isinstance(matrix, dict):
        raise RaisingError("Send the matrix as an object.")
    levels, areas = [], []
    taken: set[str] = set()
    remap_l: dict[str, str] = {}
    for raw in (matrix.get("levels") or [])[:MAX_LEVELS]:
        if not isinstance(raw, dict) or not _text(raw.get("name"), MAX_NAME):
            continue
        name = _text(raw.get("name"), MAX_NAME)
        lid = str(raw.get("id") or "")
        keep = lid and lid not in taken and lid != "*" and len(lid) <= 40 and not lid.startswith("new-")
        new = lid if keep else _slug(name, taken | {"*"})
        taken.add(new)
        remap_l[lid or new] = new
        r = raw.get("rules") if isinstance(raw.get("rules"), dict) else {}
        rules = {}
        if r.get("kev"):
            rules["kev"] = True
        if r.get("zero_day_news"):
            rules["zero_day_news"] = True
        try:
            if r.get("cvss_min") not in (None, ""):
                rules["cvss_min"] = max(0.0, min(10.0, round(float(r["cvss_min"]), 1)))
        except (TypeError, ValueError):
            raise RaisingError(f"{name}: the CVSS score must be a number from 0 to 10.") from None
        levels.append({"id": new, "name": name, "rules": rules})
    if not levels:
        raise RaisingError("Keep at least one level (\"Anything else\").")
    taken = set()
    remap_a: dict[str, str] = {}
    for raw in (matrix.get("areas") or [])[:MAX_AREAS]:
        if not isinstance(raw, dict) or not _text(raw.get("name"), MAX_NAME):
            continue
        name = _text(raw.get("name"), MAX_NAME)
        aid = str(raw.get("id") or "")
        keep = aid and aid not in taken and len(aid) <= 40 and not aid.startswith("new-")
        new = aid if keep else _slug(name, taken)
        taken.add(new)
        remap_a[aid or new] = new
        m = raw.get("match") if isinstance(raw.get("match"), dict) else {}
        planes = [p for p in (m.get("planes") or []) if p in PLANES]
        hosts = list(dict.fromkeys(h for h in (_text(h, 80) for h in (m.get("hosts") or [])) if h))
        areas.append({"id": new, "name": name, "note": _text(raw.get("note"), MAX_NOTE),
                      "match": {"planes": planes, "hosts": hosts[:MAX_PATTERNS]}})
    if not areas:
        raise RaisingError("Keep at least one area.")
    level_ids = {lv["id"] for lv in levels} | {"*"}
    cells: dict[str, dict] = {}
    raw_cells = matrix.get("cells") if isinstance(matrix.get("cells"), dict) else {}
    for old_a, row in raw_cells.items():
        aid = remap_a.get(old_a)
        if aid is None or not isinstance(row, dict):
            continue
        for old_l, cell in row.items():
            lid = "*" if old_l == "*" else remap_l.get(old_l)
            if lid not in level_ids or not isinstance(cell, dict):
                continue
            to = []
            for t in (cell.get("to") or [])[:MAX_TARGETS]:
                if isinstance(t, dict) and _text(t.get("name"), MAX_NAME):
                    to.append({"kind": "ticket" if t.get("kind") == "ticket" else "person",
                               "name": _text(t.get("name"), MAX_NAME)})
            note = _text(cell.get("note"), MAX_NOTE)
            if to or note:
                cells.setdefault(aid, {})[lid] = {"to": to, "how": "all" if cell.get("how") == "all" else "any",
                                                  "note": note}
    # "Every level" and per-level cells together would be ambiguous: the
    # per-level ones win, so drop "*" where every level has its own.
    for aid, row in cells.items():
        if "*" in row and all(lv["id"] in row for lv in levels):
            row.pop("*")
    return {"levels": levels, "areas": areas, "cells": cells}


def _who_text(cell: dict | None) -> str:
    if not cell or not cell.get("to"):
        return "nobody"
    names = [t["name"] for t in cell["to"]]
    return (" and " if cell.get("how") == "all" else " or ").join(names)


def describe_change(old: dict, new: dict) -> str:
    """One line: what a save changed, for the history list."""
    out = []
    oa = {a["id"]: a for a in old.get("areas", [])}
    na = {a["id"]: a for a in new["areas"]}
    ol = {lv["id"]: lv for lv in old.get("levels", [])}
    nl = {lv["id"]: lv for lv in new["levels"]}
    out += [f"added area {na[i]['name']}" for i in na if i not in oa]
    out += [f"removed area {oa[i]['name']}" for i in oa if i not in na]
    out += [f"renamed {oa[i]['name']} to {na[i]['name']}" for i in na if i in oa and oa[i]["name"] != na[i]["name"]]
    out += [f"changed which hosts are {na[i]['name']}'s" for i in na
            if i in oa and oa[i].get("match") != na[i]["match"]]
    out += [f"added level {nl[i]['name']}" for i in nl if i not in ol]
    out += [f"removed level {ol[i]['name']}" for i in ol if i not in nl]
    out += [f"renamed level {ol[i]['name']} to {nl[i]['name']}" for i in nl
            if i in ol and ol[i]["name"] != nl[i]["name"]]
    out += [f"changed when {nl[i]['name']} is suggested" for i in nl
            if i in ol and (ol[i].get("rules") or {}) != nl[i]["rules"]]
    if [a for a in oa if a in na] != [a for a in na if a in oa] or \
            [lv for lv in ol if lv in nl] != [lv for lv in nl if lv in ol]:
        out.append("reordered")
    for aid, area in na.items():
        if aid not in oa:
            continue
        for lid in [lv["id"] for lv in new["levels"]] + ["*"]:
            before = (old.get("cells", {}).get(aid) or {}).get(lid)
            after = (new["cells"].get(aid) or {}).get(lid)
            if before != after:
                level = "every level" if lid == "*" else nl[lid]["name"]
                was, now = _who_text(before), _who_text(after)
                if was == now:      # same people: the note or any/all changed
                    what = "note" if (before or {}).get("note") != (after or {}).get("note") else "any/all"
                    out.append(f"{area['name']} · {level}: changed the {what}")
                else:
                    out.append(f"{area['name']} · {level}: {was} → {now}")
    text = "; ".join(out) or "no changes"
    return text[:1000]


def save(session: Session, matrix, base_version: int, summary_prefix: str | None = None) -> dict:
    head = latest(session)
    if (head.id if head else 0) != int(base_version or 0):
        raise RaisingError("Someone saved a newer version while you were editing. Reload to see it, "
                           "then make your change again.", 409)
    data = clean(matrix)
    before = head.data if head else DEFAULT
    summary = describe_change(before, data)
    if head is not None and data == head.data:
        return current(session)
    if summary_prefix:
        summary = f"{summary_prefix}: {summary}"
    session.add(RaisingVersion(saved_by=_who(), data=data, summary=summary))
    session.commit()
    return current(session)


def restore(session: Session, version: int, base_version: int) -> dict:
    row = session.get(RaisingVersion, version)
    if row is None:
        raise RaisingError("No such version.", 404)
    stamp = row.saved_at.strftime("%d %b %Y %H:%M")
    return save(session, row.data, base_version, summary_prefix=f"restored version {version} ({stamp} UTC)")


# ---------------------------------------------------------------- the lookup


def cell_for(matrix: dict, area_id: str, level_id: str) -> dict | None:
    row = matrix.get("cells", {}).get(area_id) or {}
    return row.get(level_id) or row.get("*")


def area_of(matrix: dict, hostname: str, plane: str | None) -> str | None:
    """A host's area: the first whose hostname pattern fits; else the first
    whose plane is the host's."""
    name = (hostname or "").upper()
    for a in matrix["areas"]:
        if any(fnmatch.fnmatchcase(name, p.upper()) for p in a["match"].get("hosts") or []):
            return a["id"]
    for a in matrix["areas"]:
        if plane and plane in (a["match"].get("planes") or []):
            return a["id"]
    return None


def level_for(session: Session, matrix: dict, cve_id: str | None) -> tuple[str, list[str]]:
    """The first level whose rules the CVE meets, with the reasons; else the
    last level (the catch-all)."""
    levels = matrix["levels"]
    if not cve_id:
        return levels[-1]["id"], []
    cve = session.get(Cve, cve_id)
    kev = session.get(KevEntry, cve_id)
    news = None
    for lv in levels:
        rules, why = lv.get("rules") or {}, []
        if rules.get("kev") and kev is not None:
            why.append("on " + ("CISA KEV" if kev.source == "cisa" else "VulnCheck KEV") + ": exploited in the wild")
        cvss = rules.get("cvss_min")
        if cvss is not None and cve is not None and cve.cvss_score is not None and cve.cvss_score >= cvss:
            why.append(f"CVSS {cve.cvss_score:g} (rule: {cvss:g} or more)")
        if rules.get("zero_day_news"):
            if news is None:
                news = _zero_day_headline(session, cve_id)
            if news:
                why.append(f"the news calls it a zero-day or exploited: “{news[:140]}”")
        if why:
            return lv["id"], why
    return levels[-1]["id"], []


def _zero_day_headline(session: Session, cve_id: str) -> str | None:
    listed = select(ItemCve.item_id).where(ItemCve.cve_id == cve_id)
    rows = session.execute(
        select(Item.title, Item.summary).join(Source, Source.id == Item.source_id)
        .where(Source.lane.in_(NEWS_LANES), or_(Item.cve_id == cve_id, Item.id.in_(listed)))
        .order_by(func.coalesce(Item.published_at, Item.collected_at).desc()).limit(50)).all()
    for title, summary in rows:
        if ZERO_DAY.search(f"{title or ''} {summary or ''}"):
            return title
    return ""


def _cve_hosts(session: Session, cve_id: str) -> list[dict]:
    """The CVE lookup's own host list (both planes, Rapid7's included)."""
    from fastapi import HTTPException

    from app.routes.threats import cve_hosts

    try:
        return cve_hosts(cve_id, session=session, compare=None)["hosts"]
    except HTTPException:
        return []


def _host_planes(session: Session, names: list[str]) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for n in names:
        short = n.split(".")[0].lower()
        plane = session.execute(
            select(Asset.plane).where(or_(func.lower(Asset.hostname) == n.lower(),
                                          func.lower(Asset.hostname).like(f"{short}.%"),
                                          func.lower(Asset.hostname) == short)).limit(1)).scalar()
        out[n] = plane
    return out


def lookup(session: Session, cve: str | None = None, hosts: list[str] | None = None) -> dict:
    """Who to raise this to: the suggested level (and why), and each area the
    affected hosts fall in, with how many and who to raise to. Suggestions
    only; the page lets the analyst change both."""
    state = current(session)
    matrix = state["matrix"]
    cve_id = _text(cve, 30).upper() or None
    if cve_id and not _CVE.match(cve_id):
        raise RaisingError(f"{cve_id} is not a CVE id (CVE-2026-12345).")
    names = [h for h in (_text(h, 120) for h in (hosts or [])) if h][:500]
    level, why = level_for(session, matrix, cve_id)

    if names:
        planes = _host_planes(session, names)
        found = [(n, planes[n]) for n in names]
        source = "the hosts given"
    elif cve_id:
        found = [(h["hostname"], h["plane"]) for h in _cve_hosts(session, cve_id)]
        source = "the CVE's affected hosts"
    else:
        found = []
        source = None
    counts: Counter = Counter()
    unplaced = []
    for n, plane in found:
        aid = area_of(matrix, n, plane)
        if aid:
            counts[aid] += 1
        else:
            unplaced.append(n)
    cve_row = session.get(Cve, cve_id) if cve_id else None
    return {
        "version": state["version"], "cve_id": cve_id,
        "cve": ({"product": cve_row.product, "cvss": cve_row.cvss_score,
                 "kev": session.get(KevEntry, cve_id) is not None} if cve_row else None),
        "level": level, "why": why,
        "areas": [{"id": a["id"], "hosts": counts[a["id"]]} for a in matrix["areas"] if counts[a["id"]]],
        "hosts": len(found), "unplaced": unplaced[:20], "unplaced_count": len(unplaced),
        "source": source,
    }
