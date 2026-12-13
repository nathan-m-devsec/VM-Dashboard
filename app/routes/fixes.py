"""/api/fix-groups - the Sweeps page's Solutions view (app/core/fix_groups.py).

Served from this half rather than /vmapi because choosing a Windows host's
update needs its release ("Windows 11 25H2"), which only the inventory in this
half's database records; the console's asset list says "Windows 11". It reads
the same cached sweep the page shows, scoped to UK/IE the same way
(uk_scope.filter_sweep), so the two views count the same findings. A third
deliberate exception to "the VM caches are /vmapi's" (see ARCHITECTURE.md),
for that reason.

Read-only, no console calls, no VPN: everything here is already cached.
"""
from __future__ import annotations

import gc
import json
import re
import time
from collections import defaultdict
from datetime import datetime

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core import brief_facts as bf
from app.core import fix_groups
from app.core.software_hostkind import host_kind
from app.core.versions import parse
from app.db import get_session
from app.models import Asset, Cve

router = APIRouter()

LENS_KEYS = {"pt": "rapid7_pt_eu", "aged": "rapid7_aged_eu", "fresh": "rapid7_fresh_eu"}
SOLUTIONS_KEY = "rapid7_solutions_eu"

# The parsed, scoped sweep per lens, kept until the cache file changes: parsing
# a 45 MB sweep takes seconds and the answer cannot change until the next sweep.
_BASE: dict[str, tuple] = {}
# Grouped answers per filter set, for the same reason; small, so a few are kept.
_ANSWERS: dict[tuple, tuple[float, dict]] = {}
_ANSWER_TTL_S = 600


def _mtime(key: str) -> float:
    path = settings.vm_cache_path / f"{key}.json"
    return path.stat().st_mtime if path.exists() else 0.0


def _load(key: str) -> tuple[str | None, dict]:
    path = settings.vm_cache_path / f"{key}.json"
    if not path.exists():
        return None, {}
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, {}
    return record.get("fetched_at"), record.get("data") or {}


def _base(lens: str, session: Session) -> dict:
    sig = (_mtime(LENS_KEYS[lens]), _mtime(SOLUTIONS_KEY), _mtime("rapid7_assets"),
           _mtime("ninja_out_of_region"))
    hit = _BASE.get(lens)
    if hit and hit[0] == sig:
        return hit[1]

    _cache, uk_scope = bf._vm()
    fetched_at, sweep = _load(LENS_KEYS[lens])
    _, out_of_region = _load(uk_scope.OUT_OF_REGION_KEY)
    sweep = uk_scope.filter_sweep(sweep or {}, out_of_region or [])
    solutions_at, solutions = _load(SOLUTIONS_KEY)

    # The estate scope as the page computes it: the console asset list's first
    # non-empty OS per host (vm.js loadAssetIPs); hosts it has none for are
    # classified by name inside fix_groups, as the page does.
    _, assets = _load("rapid7_assets")
    os_of: dict[str, str] = {}
    for a in assets or []:
        short = fix_groups.short(a.get("host_name"))
        if short and a.get("os") and short not in os_of:
            os_of[short] = a["os"]
    kinds = {short: host_kind(short, os) for short, os in os_of.items()}

    base = {"sweep": sweep, "solutions": solutions, "kinds": kinds,
            "hosts": _host_facts(session, os_of),
            "fetched_at": fetched_at, "solutions_at": solutions_at}
    _BASE[lens] = (sig, base)
    # A parsed sweep is about half a million small objects that live until the
    # next sweep. Without this, every full garbage collection walked all of
    # them (0.27 s with three lenses loaded), stalling
    # whichever request it landed in. Frozen, they are skipped; reference
    # counting still frees them when a newer sweep replaces this one.
    gc.freeze()
    return base


# The installed software that decides an application fix's branch
# (fix_groups._BRANCHES), as the inventory names it.
_BRANCH_PRODUCTS = ("tomcat", "sql server %", "visual studio %", "% 365", "microsoft 365",
                    "office %", "word %", "excel %", "powerpoint %", "outlook %", "visio %",
                    "project %", "mongodb", ".net framework 4%", ".net", "asp.net")
_DOTNET = re.compile(r"^\.net framework (4(?:\.\d+)+)$")


def _host_facts(session: Session, os_of: dict[str, str], only: str | None = None) -> dict[str, dict]:
    """SHORT host -> what fix_groups.fix_for_host needs to know about it.
    `only`: one SHORT host name, for one asset's drawer."""
    facts: dict[str, dict] = defaultdict(
        lambda: {"edition": None, "editions": [], "products": [], "dotnet": None})
    # The inventory writes some names as "ACMEUK-LAP-DEMO-596 (192.0.2.55)" or with
    # their domain; the prefix narrows the scan, short() decides.
    one = (Asset.hostname.ilike(f"{only}%"),) if only else ()
    keep = (lambda h: fix_groups.short(h) == only) if only else (lambda h: True)

    # Every Windows edition on record for the host, MOST RECENT scan first:
    # a host such as ACME-TERMSERV-00 can carry an older Server 2016 row and a
    # newer Server 2025 row; fix_groups falls back to the older one only when the
    # newest fits no update a finding lists.
    seen_at: dict[str, list] = defaultdict(list)
    for host, os_release, seen in session.execute(
            select(Asset.hostname, Asset.os_release, func.max(Asset.last_scanned_at))
            .where(Asset.os_release.is_not(None), *one)
            .group_by(Asset.hostname, Asset.os_release)).all():
        ed = fix_groups.windows_edition(os_release)
        if ed and keep(host):
            seen_at[fix_groups.short(host)].append((seen or datetime.min, ed))
    for short, rows in seen_at.items():
        eds = []
        for _seen, ed in sorted(rows, key=lambda r: r[0], reverse=True):
            if ed not in eds:
                eds.append(ed)
        facts[short]["editions"] = eds
        facts[short]["edition"] = eds[0]
    # Failing the inventory, the edition alone from the console ("Windows 11").
    for short, os in os_of.items():
        if not facts[short]["edition"]:
            ed = fix_groups.windows_edition(os)
            facts[short]["edition"], facts[short]["editions"] = ed, [ed] if ed else []

    wanted = or_(*(func.lower(Asset.product).like(p) for p in _BRANCH_PRODUCTS))
    for host, product, version in session.execute(
            select(Asset.hostname, Asset.product, Asset.version).where(wanted, *one).distinct()).all():
        if not keep(host):
            continue
        name = " ".join(str(product or "").lower().split())
        f = facts[fix_groups.short(host)]
        f["products"].append((name, version))
        m = _DOTNET.match(name)
        if m and (f["dotnet"] is None or parse(m.group(1)) > parse(f["dotnet"])):
            f["dotnet"] = m.group(1)
    return dict(facts)


def _cve_fixes(session: Session, cves: set[str]) -> dict[str, tuple]:
    if not cves:
        return {}
    out = {}
    ids = sorted(cves)
    for i in range(0, len(ids), 900):
        for c in session.execute(select(Cve.cve_id, Cve.vendor, Cve.product, Cve.fixed_versions)
                                 .where(Cve.cve_id.in_(ids[i:i + 900]))).all():
            out[c.cve_id] = (c.vendor, c.product, c.fixed_versions or [])
    return out


@router.get("/api/fix-groups")
def fix_groups_view(
    lens: str = Query("pt"),
    cycle: str = Query(""), sev: str = Query(""), flag: str = Query(""),
    scope: str = Query(""), q: str = Query(""),
    session: Session = Depends(get_session),
) -> dict:
    if lens not in LENS_KEYS:
        raise HTTPException(status_code=404, detail="No such lens.")
    if scope not in ("", "endpoint", "server") or flag not in ("", "exploited", "malware"):
        raise HTTPException(status_code=400, detail="Unknown filter value.")
    filters = {"cycle": cycle, "sev": sev, "flag": flag, "scope": scope,
               "q": q.strip().lower()[:200]}

    base = _base(lens, session)
    key = (lens, id(base), tuple(sorted(filters.items())))
    hit = _ANSWERS.get(key)
    if hit and time.time() - hit[0] < _ANSWER_TTL_S:
        return hit[1]

    cves = {c for v in base["sweep"].get("vulns") or [] for c in fix_groups.cves_of(v)}
    result = fix_groups.group(base["sweep"], base["solutions"], hosts=base["hosts"],
                              kinds=base["kinds"], cve_fixes=_cve_fixes(session, cves),
                              filters=filters)
    answer = dict(result, lens=lens, filters=filters, fetched_at=base["fetched_at"],
                  solutions_fetched_at=base["solutions_at"],
                  hosts_with_edition=sum(1 for h in base["hosts"].values() if h["edition"]),
                  has_solutions=bool((base["solutions"] or {}).get("vid_rollups")))
    if len(_ANSWERS) > 32:
        _ANSWERS.clear()
    _ANSWERS[key] = (time.time(), answer)
    return answer


_SEVERITIES = {"Critical", "Severe", "Moderate"}


@router.post("/api/fix-groups/asset")
def asset_fix_groups(body: dict = Body(...), session: Session = Depends(get_session)) -> dict:
    """ONE asset's findings grouped by the fix that closes them: the Exposure
    drawer's Solutions view, as the sweeps' Solutions view groups the fleet.

    The page sends what it already holds: the host's findings (/vmapi's
    /api/asset-vulns) and their solutions (/vmapi's /api/asset-solutions). This
    half adds what only the inventory knows - the host's Windows release and the
    software that decides an application fix's branch - and groups. Read-only;
    the input is treated as data and nothing of it is stored."""
    host = fix_groups.short(str(body.get("host") or "")[:200])
    if not host:
        raise HTTPException(status_code=400, detail="No host named.")
    raw = body.get("vulns") or []
    if not isinstance(raw, list) or len(raw) > 20000:
        raise HTTPException(status_code=400, detail="Findings must be a list of at most 20,000.")
    solutions = {k: body.get(k, {}) for k in ("vid_rollups", "rollups")}
    if not all(isinstance(v, dict) for v in solutions.values()):
        raise HTTPException(status_code=400, detail="Solutions must be maps.")

    vulns = []
    for v in raw:
        if not isinstance(v, dict) or not v.get("id"):
            continue
        sev = str(v.get("severity") or "")
        cvss = v.get("cvss")
        vulns.append({
            "vid": str(v["id"])[:300], "title": str(v.get("title") or "")[:500],
            "product": str(v.get("product") or "")[:200],
            "cve": [str(c)[:40] for c in (v.get("cves") or [])[:200]],
            "severity": sev if sev in _SEVERITIES else "",
            "cvss": float(cvss) if isinstance(cvss, (int, float)) else None,
            "exploited": bool(v.get("exploited")), "malware": bool(v.get("malware")),
            "devices": [{"host": host}],
        })
    os_name = str(body.get("os") or "")[:200]
    facts = _host_facts(session, {host: os_name} if os_name else {}, only=host)
    cves = {c for v in vulns for c in fix_groups.cves_of(v)}
    result = fix_groups.group({"vulns": vulns}, solutions, hosts=facts,
                              kinds={host: host_kind(host, os_name or None)},
                              cve_fixes=_cve_fixes(session, cves))
    edition = (facts.get(host) or {}).get("edition")
    return dict(result, host=host, edition=fix_groups._edition_label(edition) if edition else None,
                with_a_fix=sum(1 for v in vulns if solutions["vid_rollups"].get(v["vid"])))
