"""/api/software - the third-party software register.

WHAT THIS ANSWERS. Two questions the rest of the board cannot:

  1. Review software in the context of the machines that run it.
  2. "What is this here FOR?" - some software is present because other software
     requires it. Apache NiFi wanting Chrome is not recorded by Rapid7, NinjaOne
     or Freshservice, so without somewhere to write it down that Chrome reads as
     unexplained forever and gets re-investigated every quarter.

WHY THE AGGREGATION IS SERVER-SIDE. The asset table is one row per host x
product. The page needs counts per product across the whole
estate, so shipping the rows to the browser and grouping there would be a ~40 MB
payload to render a few thousand lines. The browser gets the register already
grouped, and fetches the host list for one product only when asked.

WHY THIS LIVES ON THE HOST SIDE. The software inventory is in this half's
SQLite, pulled from the v3 console by app/jobs/inventory.py. The Software PAGE
sits in the vuln-management nav because that is where its reader is, but its
data was never in the VM cache and copying it there would give the estate two
inventories that drift. The page therefore fetches /api/software from here and
/vmapi/... for sweep install paths, and is the first page to read from both.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.bodylimit import NAME_MAX, bounded
from app.core.hostnames import short_host as _short
from app.core.identity import current_user, display_name
from app.core.install_location import location_kind
from app.core.matching import product_key, vendor_key
from app.core.software_hostkind import host_kind
from app.core.software_scope import in_scope, is_non_linux_os, is_os_package
from app.db import get_session
from app.models import Asset, JobRun, SoftwareClassification, SoftwareDependency

router = APIRouter(prefix="/api/software", tags=["software"])

# The vuln-management half's cache directory. See stale_locations() for why this
# half reads it directly rather than going through /vmapi.
# Outside the project (vm/datadirs.py, EW_VM_CACHE_DIR).
VM_CACHE = settings.vm_cache_path

VERDICTS = ("acceptable", "questionable", "unwanted")
HOST_KINDS = ("all", "endpoint", "server", "other", "unknown")


# host_pattern is WILDCARDS, not a regex. It was a regex, run against every
# hostname on every load of the register -- and a regex typed into a browser
# prompt can be catastrophic: `(a+)+$` against a long name backtracks for
# minutes, on the request thread, freezing the Software page for everyone.
# Wildcards cannot do that (fnmatch compiles `*` without nested repetition),
# and `demo-dc-*` is what anybody actually wanted to type anyway.
#
# Only these characters are accepted, so a regex typed out of habit is a 400
# that says so, not a pattern that silently matches nothing forever.
HOST_PATTERN_CHARS = re.compile(r"[a-z0-9*?._,\s-]*", re.IGNORECASE)
HOST_PATTERN_MAX = 200     # the column's width


def _host_globs(pattern: str) -> list[str]:
    """`ws-*, srv-uk-*` -> ['ws-*', 'srv-uk-*']: a comma or space separates."""
    return [g for g in re.split(r"[\s,]+", pattern.strip().lower()) if g]


def _dep_matches(dep: SoftwareDependency, hostname: str) -> bool:
    """Does this dependency cover this host?

    An empty pattern AND an empty list means "wherever this software is found",
    which is the honest default for a dependency someone recorded without
    knowing the host set yet. A pattern matches the WHOLE short host name, as
    a filename wildcard would: `demo-dc-*`, not `demo-dc-`.
    """
    short = _short(hostname)
    hosts = dep.host_list or []
    if hosts and short in {_short(h) for h in hosts}:
        return True
    if dep.host_pattern:
        # fnmatchcase, not fnmatch: fnmatch case-folds and swaps / for \ on
        # Windows only, and this must match the same way on a server.
        return any(fnmatchcase(short, g) for g in _host_globs(dep.host_pattern))
    return not hosts and not dep.host_pattern


def _classification_index(session: Session) -> dict:
    rows = session.execute(select(SoftwareClassification)).scalars().all()
    out: dict = defaultdict(dict)
    for r in rows:
        out[(r.vendor_key, r.product_key)][r.host_kind] = {
            "verdict": r.verdict, "reason": r.reason,
            "decided_by": display_name(r.decided_by),
            "decided_at": r.decided_at.isoformat() if r.decided_at else None,
        }
    return out


# The aggregation, kept between requests. Grouping 193k inventory rows takes
# ~3.3s and the answer cannot change until the estate is pulled again, which is
# a manual job that runs a few times a day. Verdicts and dependencies are NOT
# memoised with it -- they are a handful of rows, they change on every click,
# and folding them in would mean a stale verdict on screen after saving one.
_AGG_CACHE: dict[bool, tuple] = {}


def _inventory_signature(session: Session) -> tuple:
    """Cheap proof that the inventory has not been replaced.

    app/jobs/inventory.py deletes its rows and bulk-inserts the new ones in a
    single transaction, so a reader sees the whole old estate or the whole new
    one -- never half of each.

    Count AND max id AND the newest scan time, because no two of them are
    enough. The count repeats: two pulls a day apart can store the same number
    of rows. The max id looks decisive but is not -- the id column is a plain
    SQLite rowid with no AUTOINCREMENT, so deleting every row lets the next
    insert start from 1 again, and a pull of the same size lands on the same
    highest id. That pair alone would serve a stale register from the previous
    estate until the process restarted.
    """
    return session.execute(
        select(func.count(Asset.id), func.max(Asset.id),
               func.max(Asset.last_scanned_at))).one()


def _aggregate(session: Session, include_os: bool) -> tuple[dict, int]:
    hit = _AGG_CACHE.get(include_os)
    sig = _inventory_signature(session)
    if hit and hit[0] == sig:
        return hit[1], hit[2]

    rows = session.execute(
        select(Asset.vendor, Asset.product, Asset.version, Asset.hostname,
               Asset.os_release, Asset.plane, Asset.site)
    ).all()

    # Three memos over a 193k-row scan, all for the same reason: every one of
    # these is a regex over a string that repeats thousands of times, and the
    # answer cannot differ between two rows carrying it. Without them this
    # endpoint took 3.5s, which is too slow for a page that is meant to feel
    # like a list you turn over rather than a query you submit.
    kind_of: dict[str, str] = {}
    vkey_of: dict[str, str] = {}
    pkey_of: dict[str, str] = {}
    scope_of: dict[tuple, bool] = {}
    products: dict[tuple, dict] = {}

    # A distro vendor's product counts as an OS package only where it is found
    # on Linux alone: the AWS CLI on 151 Windows machines and Rancher Desktop
    # (SUSE) on 43 laptops are software somebody installed (app/core/
    # software_scope.py). One pass to see which of them reach any other OS.
    beyond_linux: set[tuple] = set()
    if not include_os:
        os_vendor: dict[str, bool] = {}
        for vendor, product, _v, _h, os_release, _p, _s in rows:
            is_os = os_vendor.get(vendor)
            if is_os is None:
                is_os = os_vendor[vendor] = is_os_package(vendor)
            if is_os and is_non_linux_os(os_release):
                beyond_linux.add((vendor, product))

    for vendor, product, version, hostname, os_release, plane, site in rows:
        if not product:
            continue
        if not include_os:
            sk = (vendor, product)
            keep = scope_of.get(sk)
            if keep is None:
                keep = scope_of[sk] = in_scope(vendor, product,
                                               linux_only=sk not in beyond_linux)
            if not keep:
                continue
        short = _short(hostname)
        kind = kind_of.get(short)
        if kind is None:
            kind = kind_of[short] = host_kind(hostname or "", os_release)

        vk = vkey_of.get(vendor)
        if vk is None:
            vk = vkey_of[vendor] = vendor_key(vendor)
        pk = pkey_of.get(product)
        if pk is None:
            pk = pkey_of[product] = product_key(product)
        key = (vk, pk)
        p = products.get(key)
        if p is None:
            p = products[key] = {
                "vendor": vendor or "Unknown", "product": product,
                "vendor_key": key[0], "product_key": key[1],
                "hosts": set(), "versions": set(), "planes": set(),
                "sites": set(), "kinds": defaultdict(set),
            }
        p["hosts"].add(short)
        p["kinds"][kind].add(short)
        if version:
            p["versions"].add(str(version))
        if plane:
            p["planes"].add(plane)
        if site:
            p["sites"].add(site)

    _AGG_CACHE[include_os] = (sig, products, len(kind_of))
    return products, len(kind_of)


def _data_times(session: Session) -> dict:
    """How old each half of the page's data is ("no data
    age anywhere"). The estate side is the last inventory load that finished;
    the package side is when the Checkmarx cache was written (its file time,
    so the 26 MB file is not parsed for one date)."""
    run = session.execute(
        select(JobRun.finished_at)
        .where(JobRun.job == "inventory", JobRun.status.in_(("ok", "degraded")),
               JobRun.finished_at.is_not(None))
        .order_by(JobRun.finished_at.desc()).limit(1)).scalar()
    path = VM_CACHE / "checkmarx_packages.json"
    cx = (datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
          if path.exists() else None)
    return {"inventory_at": run.isoformat() if run else None, "checkmarx_at": cx}


@router.get("")
def software_register(
    session: Session = Depends(get_session),
    include_os: bool = Query(False),
):
    """One row per product, with everything the page filters on.

    Every axis is computed here and sent down whole, so the browser filters
    without re-fetching. That is what makes the page feel immediate: the
    register is a few thousand rows of counts, not the 193k underlying ones.
    """
    products, host_total = _aggregate(session, include_os)
    deps = session.execute(select(SoftwareDependency)).scalars().all()
    classes = _classification_index(session)
    # Per-host stale-path counts, so the register can offer a "has a stale copy"
    # filter without shipping 1,506 path strings the table never displays. The
    # counts are the host's, not the product's -- a product row flagged here has
    # at least one machine carrying SOMETHING in a recycle bin or backup, which
    # is a lead worth opening rather than a claim about that product.
    paths = _sweep_paths()
    stale_hosts = {h for h, ps in paths.items() if any(k != "live" for k in ps.values())}

    out = []
    for key, p in products.items():
        matched = [d for d in deps
                   if (d.vendor_key, d.product_key) == key
                   and any(_dep_matches(d, h) for h in p["hosts"])]
        verdicts = classes.get(key, {})
        kinds = {k: len(v) for k, v in p["kinds"].items()}
        out.append({
            "vendor": p["vendor"], "product": p["product"],
            "vendor_key": key[0], "product_key": key[1],
            "hosts": len(p["hosts"]),
            "endpoints": kinds.get("endpoint", 0),
            "servers": kinds.get("server", 0),
            "other_hosts": kinds.get("other", 0) + kinds.get("unknown", 0),
            "versions": sorted(p["versions"])[:40],
            "version_count": len(p["versions"]),
            "planes": sorted(p["planes"]),
            "sites": len(p["sites"]),
            "vendor_known": (p["vendor"] or "Unknown") != "Unknown",
            "stale_hosts": len(p["hosts"] & stale_hosts),
            "verdicts": verdicts,
            # The page needs one answer to "has anyone looked at this", and a
            # product can carry several scoped verdicts. Reviewed means at
            # least one, so the unreviewed filter never hides something that
            # has been decided for servers but not for endpoints.
            "reviewed": bool(verdicts),
            "dependencies": [{"id": d.id, "required_by": d.required_by,
                              "note": d.note} for d in matched],
        })

    out.sort(key=lambda r: (-r["hosts"], r["product"].lower()))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "products": out,
        "total_products": len(out),
        "total_hosts": host_total,
        "os_packages_excluded": not include_os,
        **_data_times(session),
    }


@router.get("/assets")
def software_assets(
    vendor: str = Query(...),
    product: str = Query(...),
    session: Session = Depends(get_session),
):
    """Which machines carry one product, and how each is classified.

    Fetch per-host detail on demand so the product list stays compact.
    """
    vk, pk = vendor_key(vendor), product_key(product)

    # Matched in Python rather than in SQL because vendor_key/product_key are
    # the canonicalisation the rest of the board matches on, and they are not
    # expressible as a WHERE clause. The asset table is ~193k rows and this is
    # one pass over it, which measures in tens of milliseconds.
    # ONE ROW PER HOST, not per inventory row.
    #
    # Multiple installed versions can belong to the same host.
    #
    # Keyed on the short host name, the same key the register groups by, so the
    # two cannot drift. The versions are collected rather than discarded,
    # because "this box has two of them" is worth seeing.
    by_host: dict[str, dict] = {}
    for (hostname, version, os_release, plane, site, ip, scanned, agent,
         v, p) in session.execute(
            select(Asset.hostname, Asset.version, Asset.os_release, Asset.plane,
                   Asset.site, Asset.ip_address, Asset.last_scanned_at,
                   Asset.agent_present, Asset.vendor, Asset.product)).all():
        if vendor_key(v) != vk or product_key(p) != pk:
            continue
        key = _short(hostname)
        row = by_host.get(key)
        if row is None:
            row = by_host[key] = {
                "host": hostname, "versions": set(), "os": os_release,
                "plane": plane, "site": site, "ip": ip,
                "kind": host_kind(hostname or "", os_release),
                "last_scanned_at": scanned.isoformat() if scanned else None,
                "agent_present": bool(agent),
            }
        if version:
            row["versions"].add(str(version))

    matched = []
    for row in by_host.values():
        versions = sorted(row.pop("versions"))
        row["version"] = ", ".join(versions) if versions else None
        row["version_count"] = len(versions)
        matched.append(row)

    deps = [d for d in session.execute(select(SoftwareDependency)).scalars().all()
            if (d.vendor_key, d.product_key) == (vk, pk)]
    paths = _sweep_paths()
    for a in matched:
        a["explained_by"] = [d.required_by for d in deps
                             if _dep_matches(d, a["host"] or "")]
        # Every path the console recorded on this machine, with where it sits.
        # Not filtered to this product -- see _sweep_paths for why that join
        # cannot be made honestly -- so the page labels them as the host's.
        host_paths = paths.get(_short(a["host"]), {})
        a["paths"] = [{"path": p, "kind": k} for p, k in sorted(host_paths.items())]
        a["stale_paths"] = sum(1 for k in host_paths.values() if k != "live")

    matched.sort(key=lambda a: (-a["stale_paths"], a["kind"], (a["host"] or "").lower()))
    return {"vendor": vendor, "product": product, "assets": matched,
            "count": len(matched),
            "hosts_with_paths": sum(1 for a in matched if a["paths"]),
            "hosts_with_stale": sum(1 for a in matched if a["stale_paths"])}


@router.post("/classify")
def classify(
    payload: dict = Body(...),
    session: Session = Depends(get_session),
):
    """Record, change or clear one verdict.

    An empty verdict DELETES the row rather than storing a blank, because
    unreviewed is modelled as the absence of a row -- see SoftwareClassification.
    """
    vendor = bounded("vendor", payload.get("vendor"), NAME_MAX)
    product = bounded("product", payload.get("product"), NAME_MAX)
    scope = (payload.get("host_kind") or "all").strip().lower()
    verdict = (payload.get("verdict") or "").strip().lower()
    reason = bounded("reason", payload.get("reason")) or None

    if not product:
        raise HTTPException(status_code=400, detail="product is required")
    if scope not in HOST_KINDS:
        raise HTTPException(status_code=400, detail=f"host_kind must be one of {HOST_KINDS}")
    if verdict and verdict not in VERDICTS:
        raise HTTPException(status_code=400, detail=f"verdict must be one of {VERDICTS}")

    vk, pk = vendor_key(vendor), product_key(product)
    existing = session.execute(
        select(SoftwareClassification).where(
            SoftwareClassification.vendor_key == vk,
            SoftwareClassification.product_key == pk,
            SoftwareClassification.host_kind == scope)
    ).scalar_one_or_none()

    if not verdict:
        if existing:
            session.delete(existing)
            session.commit()
        return {"ok": True, "cleared": True}

    if existing:
        existing.verdict = verdict
        existing.reason = reason
        existing.decided_by = current_user()
        existing.decided_at = datetime.now(timezone.utc).replace(tzinfo=None)
    else:
        session.add(SoftwareClassification(
            vendor_key=vk, product_key=pk,
            vendor=vendor or "Unknown", product=product,
            host_kind=scope, verdict=verdict,
            reason=reason,
            decided_by=current_user()))
    session.commit()
    return {"ok": True, "verdict": verdict, "host_kind": scope}


_PATH_CACHE: dict[str, tuple] = {}


def _sweep_paths() -> dict:
    """Install paths from the cached console sweeps, indexed by host.

    KEYED ON HOST, NOT PRODUCT, and that is the whole design decision. The
    sweeps name software in the console's VULNERABILITY vocabulary -- "Apache",
    "Spring", "Oracle Java" -- which is 32 names, while the inventory names
    installed software in its own, which is 4,731. Joining those two by name
    matches almost nothing and, worse, matches it silently.

    The host name is exact in both. So the drill-down asks "what paths has the
    console recorded on THIS machine", which is a question we can answer
    honestly, and shows them beside the asset rather than claiming they are that
    product's paths.

    Cheap: 1,506 distinct paths across all three sweeps, ~147 KB of strings.
    """
    sig = tuple(
        (VM_CACHE / f"{k}.json").stat().st_mtime if (VM_CACHE / f"{k}.json").exists() else 0
        for k in ("rapid7_aged_eu", "rapid7_pt_eu", "rapid7_fresh_eu"))
    hit = _PATH_CACHE.get("idx")
    if hit and hit[0] == sig:
        return hit[1]

    by_host: dict[str, dict[str, str]] = defaultdict(dict)
    for key in ("rapid7_aged_eu", "rapid7_pt_eu", "rapid7_fresh_eu"):
        path = VM_CACHE / f"{key}.json"
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for vuln in (payload.get("data") or {}).get("vulns", []):
            for dev in (vuln.get("devices") or []):
                p = dev.get("path")
                if p:
                    by_host[_short(dev.get("host"))][p] = location_kind(p)

    _PATH_CACHE["idx"] = (sig, by_host)
    return by_host


_ADVISORY_CACHE: dict[str, tuple] = {}


def _package_inventory() -> tuple[dict, dict, str | None]:
    """(package_match index, packageName -> inventory rows, when Checkmarx was
    read), memoised on the cache file. Separate from package_advisories
    so the AI news matcher (app/core/package_news.match) reads the
    same inventory the same way rather than a second copy of this code.

    The package inventory, from the VM half's cache. Same deliberate exception
    to the seam as stale_locations(), and for the same reason: /vmapi serves
    it as one 26 MB document and this needs two fields from it.
    """
    from app.core import package_match

    path = VM_CACHE / "checkmarx_packages.json"
    sig = path.stat().st_mtime if path.exists() else 0
    hit = _ADVISORY_CACHE.get("idx")
    if hit and hit[0] == sig:
        return hit[1], hit[2], hit[3]
    payload = {}
    if path.exists():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
    data = payload.get("data") or {}
    packages = data.get("packages") or []
    by_name: dict[str, list] = defaultdict(list)
    for p in packages:
        if p.get("packageName"):
            by_name[p["packageName"]].append(p)
    idx = package_match.index(by_name.keys())
    scanned_at = payload.get("fetched_at")
    _ADVISORY_CACHE["idx"] = (sig, idx, by_name, scanned_at)
    return idx, by_name, scanned_at


def without_label(title: str | None, label: str | None) -> str:
    """"tools.jackson.core:jackson-databind: jackson-databind: Duration ..." ->
    "Duration ...". GitHub titles repeat the package the row already names, once
    in full and again by its short name. Prose that merely starts
    with the name ("undici vulnerable to ...") is kept."""
    text = (title or "").strip()
    name = (label or "").strip()
    if name and text.lower().startswith(name.lower() + ":"):
        text = text[len(name) + 1:].lstrip()
        short = re.split(r"[:/]", name)[-1]
        if short and text.lower().startswith(short.lower() + ":"):
            text = text[len(short) + 1:].lstrip()
    return text or (title or "")


@router.get("/package-advisories")
def package_advisories(days: int = Query(90), session: Session = Depends(get_session)):
    """Advisories that name a package we actually pull.

    THE AUTOMATED HALF of the Packages view. The manual lookup answers "I heard
    about X, do we run it"; this asks the same question of every advisory that
    named a package, without waiting for somebody to hear about it.

    Matching is deliberately loose -- see app/core/package_match.py. A false
    positive costs a glance; a miss means the board stayed quiet about an
    advisory naming something we ship.

    WHAT IT MATCHES ON. `Item.label` -- the name a collector put in front of the
    title. For GitHub advisories that is the package; for NVD it is the product
    written from the CVE's CPE data. Both are used, deliberately: restricting to
    GitHub would discard the larger source for no reason beyond tidiness, and
    an NVD product name that happens to match a package we pull is exactly the
    kind of lead this is meant to surface.

    THREE CEILINGS, REPORTED RATHER THAN HIDDEN:

    1. An advisory with no label cannot be matched by anyone, us or a human
       reading the same row. GitHub's list endpoint often returns an advisory
       with no populated `vulnerabilities[]`, and the collector then falls back
       to the GHSA id -- those are filtered out here rather than matched on.
    2. The ecosystem is lost. The collector puts it in `extra`, which Item does
       not persist, so a PyPI advisory can match a Maven artifact of the same
       name. That is the recall-favouring trade, stated so a reader can discount
       it rather than be surprised by it.
    3. VERSION IS NOT COMPARED. A match means "an advisory named something we
       pull", not "we are running an affected version". The affected range lives
       in `extra` too and is not persisted, so narrowing by version would mean
       inventing a range we do not have. The row shows which versions we hold so
       a human can make that call.
    """
    from app.core import package_match
    from app.models import Item, Source

    # Cache the advisory matches until new
    # advisories are collected or the inventory is re-pulled, both of which are
    # jobs rather than page loads -- so memoise on exactly those two signals.
    # Clamped, as the AI news window is: a huge window used to overflow
    # timedelta and answer 500.
    days = min(max(1, days), 3650)
    inv_path = VM_CACHE / "checkmarx_packages.json"
    signature = (
        days,
        inv_path.stat().st_mtime if inv_path.exists() else 0,
        session.execute(select(func.count(Item.id), func.max(Item.id))).one(),
    )
    cached = _ADVISORY_CACHE.get("response")
    if cached and cached[0] == signature:
        return cached[1]

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=max(1, days))

    # Advisories whose label is a package name. The collector sets label to the
    # package when it has one and to the GHSA id when it does not, so a label
    # that looks like an id is one we cannot match on.
    rows = session.execute(
        select(Item.label, Item.title, Item.url, Item.cve_id, Item.published_at,
               Source.name, Source.lane)
        .join(Source, Source.id == Item.source_id)
        .where(Item.label.is_not(None),
               Item.published_at.is_not(None),
               Item.published_at >= since)
    ).all()

    named = [r for r in rows
             if r[0] and not str(r[0]).upper().startswith("GHSA-")]

    idx, by_name, scanned_at = _package_inventory()

    out = []
    for label, title, url, cve, published, source, lane in named:
        hits = package_match.find(label, idx)
        if not hits:
            continue
        rows_for = [row for name in hits for row in by_name.get(name, [])]
        projects = sorted({r.get("projectName") for r in rows_for if r.get("projectName")})
        out.append({
            "advisory": label,
            "title": without_label(title, label),
            "url": url,
            "cve": cve,
            "published_at": published.isoformat() if published else None,
            "source": source,
            # THE DISTINCTION THIS VIEW MOST NEEDS TO MAKE. Everything else here
            # is "an advisory named a package we pull" -- a vulnerability in
            # something legitimate, which you fix by upgrading. A malicious
            # package is not a flaw in a dependency, it IS the attack: the
            # response is to pull the build, not to bump a version. The two
            # rendered identically and sorted together until this flag existed.
            #
            # Read from the SOURCE's lane rather than from the item, because the
            # lane is what the collector declared and cannot drift per row.
            "malicious": lane == "malicious_package",
            "matched_packages": sorted(hits),
            "rows": len(rows_for),
            "projects": projects,
            "project_count": len(projects),
            # PROJECTS, like project_count beside them. Counting inventory
            # rows (package x version x project) would put "used" and
            # "direct" in a different unit from the column next to them.
            "direct": len({r.get("projectName") for r in rows_for
                           if r.get("relation") == "Direct" and r.get("projectName")}),
            "used": len({r.get("projectName") for r in rows_for
                         if r.get("usage") == "Used" and r.get("projectName")}),
            "versions": sorted({str(r.get("packageVersion")) for r in rows_for
                                if r.get("packageVersion")})[:12],
            "version_count": len({str(r.get("packageVersion")) for r in rows_for
                                  if r.get("packageVersion")}),
        })

    # Malicious first, unconditionally, ahead of the usage ordering. A malicious
    # package in one unused transitive dependency still outranks a CVE in
    # something fifty projects import directly.
    out.sort(key=lambda r: (not r["malicious"], -(r["used"]), -(r["direct"]),
                            -(r["project_count"])))
    response = {
        "advisories_considered": len(rows),
        "with_a_package_name": len(named),
        "matched": len(out),
        "malicious_matched": sum(1 for r in out if r["malicious"]),
        "window_days": days,
        "inventory_fetched_at": scanned_at,
        "items": out,
    }
    _ADVISORY_CACHE["response"] = (signature, response)
    return response


@router.get("/malicious-packages")
def malicious_packages():
    """Versions this estate ships that OSV knows to be malicious releases.

    THE OTHER HALF OF THE MALWARE QUESTION. The Advisories view above answers
    "did an advisory name a package we pull", which is a NAME match and says
    nothing about versions. This answers the narrower and far more actionable
    one: is a version we actually hold a known-poisoned release.

    The difference is not academic. Matching the inventory on name alone finds
    30 "malicious" packages; asking OSV about the versions finds 4, and the
    other 26 are releases either side of the compromised one -- chalk's poisoned
    build is 5.6.1 and we hold 4.1.1, ansi-styles' is 6.2.2 and we hold 6.2.1
    and 6.2.3. Those 26 are not leads worth chasing, they are a wrong answer.

    Served straight from the sweep's cache. The comparison is OSV's, done
    server-side with each ecosystem's own version semantics -- see
    vm/osv_sweep.py for why none of that arithmetic lives here.

    A MISSING CACHE IS "THE SWEEP HAS NOT RUN", NOT AN ERROR, and not zero
    either: `swept` says which, so the page can tell "we checked and found
    nothing" apart from "we have not checked".
    """
    path = VM_CACHE / "osv_malicious.json"
    if not path.exists():
        return {"swept": False, "hits": [], "malicious_versions": 0,
                "versions_checked": 0, "unevaluated_count": 0, "fetched_at": None}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"swept": False, "hits": [], "malicious_versions": 0,
                "versions_checked": 0, "unevaluated_count": 0, "fetched_at": None}

    data = payload.get("data") or {}
    # Grouped by reason rather than listed: 14 Bower rows is a fact about the
    # sweep's coverage, not 14 things to read.
    reasons: dict[str, int] = {}
    for u in data.get("unevaluated") or []:
        reasons[u.get("reason", "unknown")] = reasons.get(u.get("reason", "unknown"), 0) + 1

    return {
        "swept": True,
        "fetched_at": payload.get("fetched_at"),
        "hits": data.get("hits") or [],
        "malicious_versions": data.get("malicious_versions", 0),
        # Split, because they are different statements. version_specific means
        # OSV compared the version and ours is affected. package_level means the
        # record flags the package at any version, so the row is a reference to
        # check rather than proof that malicious code is running.
        "version_specific": data.get("version_specific", 0),
        "package_level": data.get("package_level", 0),
        "versions_checked": data.get("versions_checked", 0),
        "inventory_rows": data.get("inventory_rows", 0),
        "unevaluated_count": data.get("unevaluated_count", 0),
        "unevaluated_reasons": sorted(reasons.items(), key=lambda kv: -kv[1]),
        "lookup_failures": data.get("lookup_failures", 0),
        "elapsed_s": data.get("elapsed_s"),
    }


@router.get("/ai-news-packages")
def ai_news_packages(days: int = Query(90), session: Session = Depends(get_session)):
    """Packages security news named, read out of the article by the AI.

    The third answer on Malicious versions. OSV above says a
    version we hold IS a malicious release; an advisory says a package was
    named in a malware feed; this says a news article named it, often days
    before either. Every row is AI-derived and labelled so, carries the
    article's own sentence and link, and was matched against the inventory
    here, locally -- see app/core/package_news.py. Rows we do not pull are
    returned too, filed separately: "named in the news, we don't pull it" is
    an answer, not a gap.
    """
    from app.core import package_news

    return package_news.listing(session, days=days)


@router.get("/locations")
def stale_locations():
    """Software found somewhere nobody runs anything, per host.

    ONE ROW PER HOST AND PATH, which is the grain the work happens at: clearing
    these means going to a machine and emptying a recycle bin or deleting a
    backup folder, so the machine is the unit, not the vulnerability.

    Built from all per-device paths so the sweep's display sample does not
    limit the totals.

    Read-only, and a missing cache is "no sweep has run", not an error.
    """
    idx = _sweep_paths()
    items = [
        {"host": host, "path": p, "kind": kind}
        for host, paths in idx.items()
        for p, kind in paths.items()
        if kind != "live"
    ]
    items.sort(key=lambda r: (r["kind"], r["host"], r["path"]))
    by_kind: dict[str, int] = defaultdict(int)
    for r in items:
        by_kind[r["kind"]] += 1
    return {
        "items": items,
        "total": len(items),
        "hosts": len({r["host"] for r in items}),
        "distinct_paths": len({r["path"] for r in items}),
        "by_kind": dict(by_kind),
        "swept": bool(idx),
    }


def _dep_coverage(session: Session, deps) -> dict[int, dict]:
    """Per dependency: how many hosts have the product installed, and how many
    of those its pattern or list covers. A pattern that matches
    no host -- "Servers" typed as if it were a scope -- used to sit there
    silently doing nothing."""
    if not deps:
        return {}
    wanted = {d.product_key for d in deps}
    names = [n for n in session.execute(select(Asset.product).distinct()).scalars()
             if n and product_key(n) in wanted]
    installed: dict[str, set[str]] = defaultdict(set)
    if names:
        for prod, host in session.execute(
                select(Asset.product, Asset.hostname).where(Asset.product.in_(names)).distinct()):
            if host:
                installed[product_key(prod)].add(host)
    out = {}
    for d in deps:
        hosts = installed.get(d.product_key, set())
        out[d.id] = {"installed_hosts": len({_short(h) for h in hosts}),
                     "covered_hosts": len({_short(h) for h in hosts if _dep_matches(d, h)})}
    return out


@router.get("/dependencies")
def list_dependencies(session: Session = Depends(get_session)):
    deps = session.execute(select(SoftwareDependency)).scalars().all()
    cover = _dep_coverage(session, deps)
    return {"dependencies": [{
        "id": d.id, "vendor": d.vendor, "product": d.product,
        "required_by": d.required_by, "note": d.note,
        "host_pattern": d.host_pattern, "host_list": d.host_list or [],
        "recorded_by": d.recorded_by,
        "recorded_at": d.recorded_at.isoformat() if d.recorded_at else None,
        **cover.get(d.id, {}),
    } for d in deps]}


@router.post("/dependencies")
def add_dependency(payload: dict = Body(...), session: Session = Depends(get_session)):
    product = bounded("product", payload.get("product"), NAME_MAX)
    required_by = bounded("required_by", payload.get("required_by"), NAME_MAX)
    note = bounded("note", payload.get("note")) or None
    if not product or not required_by:
        raise HTTPException(status_code=400,
                            detail="product and required_by are both required")
    pattern = (payload.get("host_pattern") or "").strip() or None
    if pattern:
        # Validated on the way in, so a typo is a 400 the analyst can see and
        # fix rather than a dependency that silently matches nothing forever.
        if len(pattern) > HOST_PATTERN_MAX:
            raise HTTPException(status_code=400, detail=(
                f"host_pattern is longer than {HOST_PATTERN_MAX} characters"))
        if not HOST_PATTERN_CHARS.fullmatch(pattern):
            raise HTTPException(status_code=400, detail=(
                "host_pattern takes wildcards, not a regex: * for any run of "
                "characters, ? for one, commas between alternatives -- "
                "e.g. demo-dc-* or ws-*, srv-uk-*"))

    vendor = bounded("vendor", payload.get("vendor"), NAME_MAX)
    raw_hosts = payload.get("host_list") or []
    if not isinstance(raw_hosts, list) or len(raw_hosts) > 2000:
        raise HTTPException(status_code=400, detail="host_list must be a list of at most 2,000.")
    hosts = [bounded("host_list entry", h, 200) for h in raw_hosts]
    hosts = [h for h in hosts if h]
    dep = SoftwareDependency(
        vendor_key=vendor_key(vendor), product_key=product_key(product),
        vendor=vendor or "Unknown", product=product,
        required_by=required_by, note=note,
        host_pattern=pattern, host_list=hosts or None,
        recorded_by=current_user())
    session.add(dep)
    session.commit()
    return {"ok": True, "id": dep.id}


@router.delete("/dependencies/{dep_id}")
def remove_dependency(dep_id: int, session: Session = Depends(get_session)):
    session.execute(delete(SoftwareDependency).where(SoftwareDependency.id == dep_id))
    session.commit()
    return {"ok": True}
