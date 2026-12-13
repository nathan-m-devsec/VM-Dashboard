"""Inventory: replace the seeded corporate estate with real Rapid7 data.

Swaps `seed/mock_assets.py` for the UK/EU Security Console. Only the corporate
plane changes - the product plane still has no real source, because Checkmarx
is deferred, and inventing one would be exactly the dishonesty this board
exists to prevent.

Three mapping decisions worth understanding:

1. COVERAGE IS DERIVED FROM EVIDENCE, NOT DECLARED. A (vendor, product) pair is
   marked fingerprintable because the scanner has actually reported a version
   for it somewhere in the estate. The old hand-written coverage table was a
   statement of intent; this is a statement of fact.

2. `credentialed_scan` MEANS "SOMETHING AUTHENTICATED LOOKED". The console's
   asset history has no field distinguishing a credentialed scan from an
   unauthenticated one - only SCAN / AGENT-IMPORT types. But software inventory
   is only ever produced by an agent running locally or by a credentialed scan.
   So a populated software array IS the evidence of authenticated visibility,
   and an empty one is the evidence of its absence. That is inference from data
   rather than assumption, which is the standard the resolver is held to.

3. THE PLANE SPLIT COMES FROM CONSOLE TAGS, NOT FROM GUESSWORK. The console
   carries explicit production tags, and PRODUCT_PLANE_TAGS below lists exactly
   which ones this job treats as the product plane. Anything untagged defaults
   to corporate. The list is deliberately short, explicit and editable rather
   than a hostname-pattern heuristic: if it is wrong, it is wrong visibly and
   someone can correct one line. Tags whose meaning was ambiguous were left
   out on purpose - see the note on the constant.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.collectors.rapid7 import (
    EstateRefused, build_client, iter_assets, iter_site_assets, preflight,
)
from app.core.matching import canon_product, canon_vendor, product_key, vendor_key
from app.models import Asset, AssetSite, Coverage, JobRun, Plane

log = logging.getLogger("exposurewall.inventory")

SOURCE_SYSTEM = "rapid7-console-uk"

# Seeded rows carry this prefix (see seed/mock_assets.py) so mock data can never
# be mistaken for a real integration's, either on screen or by the delete below.
SEED_PREFIX = "seed-"

# Site membership comes from the console's own site listings. It used to be the
# literal string "UK" for every host - one bar on a chart headed "Coverage by
# site", carrying no information and implying a site boundary that was never
# collected. The console actually has 20 sites, and the split that matters
# ("Demo External - All Addresses" against "Demo Internal - Gateway") was sitting one
# request away.
#
# It is not free: there is no cheap membership endpoint, so placement has to
# come from the listing that also returns the heavy record. It is affordable
# because the per-site sweep replaces the global listing.
UNPLACED_SITE = "Unplaced"

# Stands in for an asset the console holds but has never fingerprinted: no
# software, no OS. See the tail of asset_rows().
UNFINGERPRINTED = "Unfingerprinted host"

# What puts a host on the product (production) plane: the
# console's ASSET GROUPS, which are where each asset truly sits, and its tags,
# wherever the name says production -- "Prod - DemoApp", "Domain - prod.demoapp.example",
# "VLAN - Example Region A - Shared Prod", "CORE - DEMOAPPPROD". In a prod group OR
# carrying a prod tag: "better to be safe than sorry". Everything else is
# corporate.
#
# By name, not a hand list, so a new "Prod - ..." group counts the day it is
# made. Auditable all the same: the sweep logs and records exactly which groups
# and tags matched (summary "product_plane_from").
#
# The five fixed tags this replaced also held "Demo Directory - Servers", which made
# the example directory's servers production. Workplace IT owns that domain, so
# they are corporate; the two AWS Prod VLANs (39 hosts) the tags
# never covered are production.
_PROD_NAME = re.compile(r"prod", re.I)
_NOT_PROD = re.compile(r"non[- _]?prod|pre[- _]?prod", re.I)


def is_production_name(name: str | None) -> bool:
    return bool(name) and bool(_PROD_NAME.search(name)) and not _NOT_PROD.search(name)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        text = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


# ---------------------------------------------------------------- mapping


def build_group_index(client) -> tuple[dict[int, list[str]], dict[str, int]]:
    """(asset id -> the asset groups it is in, group name -> size), from the
    console's asset groups: one listing and one membership call per group
    (about 100 small requests on a typical console). Unreadable groups are left out;
    an unreadable listing gives nothing, never a failed sweep."""
    index: dict[int, list[str]] = defaultdict(list)
    sizes: dict[str, int] = {}
    try:
        groups, page = [], 0
        while True:
            r = client.get(f"/api/3/asset_groups?size=500&page={page}")
            r.raise_for_status()
            body = r.json()
            groups += body.get("resources") or []
            page += 1
            if page >= ((body.get("page") or {}).get("totalPages") or 1):
                break
    except Exception as exc:  # noqa: BLE001
        log.warning("could not read asset groups; planes come from tags alone: %s", exc)
        return {}, {}
    for g in groups:
        if not g.get("name") or g.get("id") is None:
            continue
        try:
            members, page = [], 0
            while True:
                r = client.get(f"/api/3/asset_groups/{g['id']}/assets?size=5000&page={page}")
                r.raise_for_status()
                body = r.json()
                # Bare ids here, unlike a tag's {id, sources} records.
                members += [m if isinstance(m, int) else m.get("id")
                            for m in body.get("resources") or []]
                page += 1
                if page >= ((body.get("page") or {}).get("totalPages") or 1):
                    break
        except Exception as exc:  # noqa: BLE001
            log.warning("asset group %s unreadable: %s", g.get("name"), exc)
            continue
        sizes[g["name"]] = len(members)
        for asset_id in members:
            if asset_id is not None:
                index[asset_id].append(g["name"])
    log.info("asset groups: %d read, %d assets in at least one", len(sizes), len(index))
    return dict(index), sizes


def build_plane_index(client, group_index: dict[int, list[str]] | None = None,
                      decided_by: list[str] | None = None) -> dict[int, str]:
    """asset id -> plane: product when one of its asset groups, or one of its
    tags, is named for production (is_production_name). Corporate otherwise.

    `decided_by`, when given, receives the names of the groups and tags that
    matched, for the run's summary.
    """
    index: dict[int, str] = {}
    matched_groups = set()
    for asset_id, names in (group_index or {}).items():
        prod = [n for n in names if is_production_name(n)]
        if prod:
            index[asset_id] = Plane.PRODUCT.value
            matched_groups.update(prod)
    if decided_by is not None:
        decided_by.extend(f"group: {n}" for n in sorted(matched_groups))
    try:
        r = client.get("/api/3/tags?size=500")
        r.raise_for_status()
        tags = r.json().get("resources") or []
    except Exception as exc:
        log.warning("could not read tags; the product plane is the prod groups alone: %s", exc)
        return index

    matched = [t for t in tags if is_production_name(t.get("name"))]
    if decided_by is not None:
        decided_by.extend(f"tag: {t['name']}" for t in sorted(matched, key=lambda t: t["name"]))

    for tag in matched:
        try:
            r = client.get(f"/api/3/tags/{tag['id']}/assets?size=5000")
            r.raise_for_status()
        except Exception as exc:
            log.warning("tag %s unreadable: %s", tag.get("name"), exc)
            continue
        ids = [a.get("id") for a in (r.json().get("resources") or []) if a.get("id")]
        for asset_id in ids:
            index[asset_id] = Plane.PRODUCT.value
        log.info("tag %-32s -> %4d asset(s)", tag.get("name"), len(ids))

    log.info("plane index: %d asset(s) on the product plane", len(index))
    return index


def build_tag_index(client) -> dict[int, dict[str, list[str]]]:
    """asset id -> {"owner": [...], "criticality": [...], "location": [...]},
    from the console's tags of those types: a few dozen small requests.
    The VM pages show them as the Insight cloud did; a tag that cannot be read
    leaves those fields empty, never fails the sweep."""
    index: dict[int, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    sizes: dict[str, int] = {}
    try:
        r = client.get("/api/3/tags?size=500")
        r.raise_for_status()
        tags = r.json().get("resources") or []
    except Exception as exc:  # noqa: BLE001
        log.warning("could not read tags; owner, criticality and location left empty: %s", exc)
        return {}
    for tag in tags:
        kind = str(tag.get("type") or "").lower()
        if kind not in ("owner", "criticality", "location") or not tag.get("name"):
            continue
        try:
            r = client.get(f"/api/3/tags/{tag['id']}/assets?size=5000")
            r.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            log.warning("tag %s unreadable: %s", tag.get("name"), exc)
            continue
        members = [a["id"] for a in r.json().get("resources") or [] if a.get("id") is not None]
        sizes[tag["name"]] = len(members)
        for asset_id in members:
            index[asset_id][kind].append(tag["name"])
    # Smallest tag first, as with sites (choose_primary_sites): "Billing" is on
    # 770 machines, "DBA" on 19, and a machine with both is the DBAs'.
    return {k: {kind: sorted(names, key=lambda n: (sizes.get(n, 0), n)) for kind, names in v.items()}
            for k, v in index.items()}


# Names that are true of every machine and therefore identify none of them.
# A host reporting "localhost" is not called localhost; its agent simply had
# nothing better to say, and taking it at face value put a machine on the board
# under a name no one could act on.
NON_IDENTIFYING = {"localhost", "localhost.localdomain", "unknown",
                   "(none)", "none", "-"}


def _hostname_of(record: dict) -> str:
    """The most identifying name the console offers for this asset.

    Falls past any name that identifies nothing, then to the address, then to
    the console's own asset id - which is at least unique and joinable.
    """
    candidates = [record.get("hostName")]
    candidates += [n.get("name") for n in (record.get("hostNames") or [])]
    for candidate in candidates:
        name = (candidate or "").strip()
        if name and name.lower() not in NON_IDENTIFYING:
            return name
    return str(record.get("ip") or f"asset-{record.get('id')}")


def _mac_of(record: dict) -> str | None:
    """The host's hardware address, normalised.

    The console reports it top-level and again per address; they agree on a
    single-homed host and the top-level one is what it treats as primary.
    Normalised to lowercase colon-separated so two spellings of one NIC cannot
    look like two machines.
    """
    mac = record.get("mac")
    if not mac:
        for address in record.get("addresses") or []:
            if address.get("mac"):
                mac = address["mac"]
                break
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", str(mac)).lower()
    if len(cleaned) != 12:
        # Not a MAC we recognise. Keep it rather than discard it, but do not
        # pretend it is normalised.
        return str(mac)[:32]
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))


def asset_rows(record: dict, plane_index: dict[int, str] | None = None,
               site: str = UNPLACED_SITE) -> list[dict]:
    """One Rapid7 asset -> its OS row plus one row per installed package."""
    asset_id = record.get("id")
    hostname = _hostname_of(record)

    history = record.get("history") or []
    dates = [_parse_dt(h.get("date")) for h in history]
    last_seen = max([d for d in dates if d], default=None)
    has_agent = any(h.get("type") == "AGENT-IMPORT" for h in history)

    software = record.get("software") or []
    # See note 2: software inventory is the evidence of authenticated visibility.
    authenticated = bool(software)

    common = {
        "hostname": str(hostname)[:120],
        "ip_address": (str(record.get("ip"))[:45] if record.get("ip") else None),
        "console_asset_id": asset_id,
        "site": site,
        # The console's own answer to "did we ever assess this host for
        # vulnerabilities". Stronger than inferring it from an agent being
        # installed, and it only ever REMOVES a coverage claim - see
        # confidence._is_covered.
        "assessed_for_vulns": record.get("assessedForVulnerabilities"),
        "os_release": (str(record.get("os"))[:120] if record.get("os") else None),
        "mac_address": _mac_of(record),
        "plane": (plane_index or {}).get(asset_id, Plane.CORPORATE.value),
        "source_system": SOURCE_SYSTEM,
        "last_scanned_at": last_seen,
        "agent_present": has_agent,
        "credentialed_scan": authenticated,
    }

    rows: list[dict] = []

    fingerprint = record.get("osFingerprint") or {}
    if fingerprint.get("product") or fingerprint.get("vendor"):
        rows.append({
            **common,
            "vendor": canon_vendor(fingerprint.get("vendor") or "")[:120] or "Unknown",
            "product": canon_product(fingerprint.get("product") or "")[:160] or "Unknown",
            "version": (fingerprint.get("version") or None),
        })

    seen: set[tuple[str, str, str | None]] = set()
    for entry in software:
        vendor = (entry.get("vendor") or "").strip()
        product = (entry.get("product") or "").strip()
        if not product:
            continue
        version = (entry.get("version") or None)
        key = (vendor_key(vendor), product_key(product), version)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            **common,
            "vendor": (canon_vendor(vendor) or "Unknown")[:120],
            "product": canon_product(product)[:160],
            "version": str(version)[:60] if version else None,
        })

    if not rows:
        # No software and no OS fingerprint, so nothing above emitted a row and
        # the machine fell out of the estate entirely. The console knows it
        # exists - "External - AWS WAN IPs" is four such assets - and a host we
        # know nothing about is the definition of an uncovered one, so dropping
        # it flattered the coverage figures by hiding its worst cases.
        #
        # Deliberately vendor/product "Unknown"/UNFINGERPRINTED so it can never
        # match an advisory: products_match() will not pair it with anything,
        # so it counts for coverage and for nothing else.
        rows.append({**common, "vendor": "Unknown", "product": UNFINGERPRINTED,
                     "version": None})

    return rows


def _disambiguate_hostnames(rows: list[dict]) -> tuple[list[dict], int]:
    """Make the hostname identify one machine.

    Distinct machines can share a hostname. Combining them can undercount the
    estate and attach a finding to the wrong machine.

    A name is only split where the ADDRESSES differ. The same host seen twice -
    once by the agent, once by a network scan - shares an address and stays one
    machine, which is the case the original collapse was written for.
    """
    addresses: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        if row.get("ip_address"):
            addresses[row["hostname"]].add(row["ip_address"])

    ambiguous = {name for name, ips in addresses.items() if len(ips) > 1}
    if not ambiguous:
        return rows, 0

    for row in rows:
        if row["hostname"] in ambiguous and row.get("ip_address"):
            row["hostname"] = f"{row['hostname']} ({row['ip_address']})"[:120]
    return rows, len(ambiguous)


def choose_primary_sites(
    memberships: dict[int, set[str]], sizes: dict[str, int]
) -> dict[int, str]:
    """Prefer the smallest site when an asset has multiple memberships.

    Name is the tie-break so the answer does not depend on dict ordering; a
    site chart that reshuffles between runs looks like the estate moved.
    """
    primary: dict[int, str] = {}
    for asset_id, names in memberships.items():
        if not names:
            continue
        primary[asset_id] = min(names, key=lambda n: (sizes.get(n, 0), n))
    return primary


def site_memberships(
    rows_by_asset: dict[int, list[dict]], memberships: dict[int, set[str]]
) -> list[dict]:
    """Every (hostname, site) the console asserts, not just the primary one.

    Keyed on the hostname AFTER disambiguation and plane normalisation, because
    that is the unit every site figure on the board counts. Two console records
    for one machine contribute both their sites to that one host.
    """
    by_host: dict[str, set[str]] = defaultdict(set)
    for asset_id, built in rows_by_asset.items():
        if not built:
            continue
        hostname = built[0]["hostname"]
        by_host[hostname].update(memberships.get(asset_id, ()))
    return [
        {"hostname": hostname, "site": site}
        for hostname in sorted(by_host)
        for site in sorted(by_host[hostname])
    ]


def _drop_duplicate_rows(rows: list[dict]) -> tuple[list[dict], int]:
    """One row per (host, vendor, product, version).

    Re-registered agents can duplicate installed software records.

    The most recently scanned record wins, so the surviving row carries the
    freshest scan date, address and coverage flags rather than an arbitrary one.
    """
    best: dict[tuple, dict] = {}
    for row in rows:
        key = (row["hostname"], row["vendor"], row["product"], row["version"])
        held = best.get(key)
        if held is None or _newer(row, held):
            best[key] = row
    return list(best.values()), len(rows) - len(best)


def _newer(row: dict, held: dict) -> bool:
    """Later scan wins; console asset id breaks a tie so runs are repeatable."""
    a, b = row.get("last_scanned_at"), held.get("last_scanned_at")
    if a != b:
        if a is None:
            return False
        if b is None:
            return True
        return a > b
    return (row.get("console_asset_id") or 0) > (held.get("console_asset_id") or 0)


def _normalise_planes(rows: list[dict]) -> list[dict]:
    """A host belongs to one plane, not to several.

    Console assets outnumber hostnames by about 5% - the console holds
    duplicate records for a machine seen by both an agent and a scan. When two
    such records disagree about tagging, the host would otherwise appear on
    both planes and be counted twice in figures that are supposed to partition
    the estate.

    Production tagging is positive evidence, so any host tagged product on any
    of its records is treated as product throughout.
    """
    product_hosts = {
        r["hostname"] for r in rows if r["plane"] == Plane.PRODUCT.value
    }
    moved = 0
    for row in rows:
        if row["hostname"] in product_hosts and row["plane"] != Plane.PRODUCT.value:
            row["plane"] = Plane.PRODUCT.value
            moved += 1
    if moved:
        log.info("%d row(s) re-planed so each host sits on exactly one plane", moved)
    return rows


# ---------------------------------------------------------------- coverage


def derive_coverage(rows: list[dict]) -> list[dict]:
    """What the toolset demonstrably CAN see, from what it actually reported.

    A product is fingerprintable if a version was resolved for it on at least
    one host. Anything the scanner has never produced a version for is not
    claimed as visible - which is what keeps CONFIRMED_ABSENT honest.
    """
    versioned: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = (row["vendor"], row["product"])
        entry = versioned.setdefault(
            key, {"vendor": row["vendor"], "product": row["product"], "hosts": 0, "versioned": 0}
        )
        entry["hosts"] += 1
        if row["version"]:
            entry["versioned"] += 1

    out = []
    for entry in versioned.values():
        can_see = entry["versioned"] > 0
        out.append({
            "vendor": entry["vendor"],
            "product": entry["product"],
            "can_fingerprint": can_see,
            "scanner": "Rapid7 InsightVM (UK/EU console)" if can_see else None,
            "notes": (
                f"Version resolved on {entry['versioned']} of {entry['hosts']} host(s) "
                "reporting this product"
                if can_see else
                f"Present on {entry['hosts']} host(s) but no version ever resolved"
            ),
        })
    return out


# ---------------------------------------------------------------- the job


# How far back the estate gate looks for the largest good sweep. The largest,
# not the latest: taking the latest alone would let a grant shrinking by 9% a
# day walk the floor down unnoticed. A week of churn is never 10% here.
ESTATE_WINDOW = timedelta(days=7)

# A person accepting a smaller estate on the Collection page is recorded as a
# job_run row of its own (who, when, the counts), so it travels with the
# database when the dashboard moves server and needs no table of its own.
ACCEPT_JOB = "estate-accept"


def _sweep_counts(row: JobRun) -> tuple[int | None, int | None]:
    s = row.summary or {}
    gate = s.get("preflight") or {}
    # Older sweeps recorded only what they collected, which the
    # stray pass makes equal to the console's own total.
    assets = gate.get("assets_visible", s.get("assets_from_console"))
    sites = gate.get("sites_visible")
    return (assets if isinstance(assets, int) and assets > 0 else None,
            sites if isinstance(sites, int) and sites > 0 else None)


def estate_reference(session: Session) -> dict | None:
    """What the estate gate compares the console's count with.

    The largest estate a good sweep saw in the week up to the latest good
    sweep, counted only from sweeps after the last time someone accepted a
    smaller estate. Gradual churn moves it with the estate; a drop of more
    than 10% inside a week still stops the sweep, because that is what a lost
    site grant looks like. None = no good sweep and nothing accepted: the gate
    falls back to its constants.
    """
    accepted = session.execute(
        select(JobRun).where(JobRun.job == ACCEPT_JOB, JobRun.status == "ok")
        .order_by(JobRun.started_at.desc()).limit(1)
    ).scalar()
    q = select(JobRun).where(JobRun.job == JOB_NAME, JobRun.status == "ok",
                             JobRun.finished_at.is_not(None))
    if accepted is not None:
        q = q.where(JobRun.finished_at > accepted.started_at)
    good = []
    for row in session.execute(q.order_by(JobRun.finished_at.desc()).limit(40)).scalars():
        assets, sites = _sweep_counts(row)
        if assets is not None:
            good.append((row, assets, sites))
    if good:
        newest = good[0][0].finished_at
        window = [g for g in good if g[0].finished_at >= newest - ESTATE_WINDOW]
        row, assets, _ = max(window, key=lambda g: g[1])
        sites = max((g[2] for g in window if g[2] is not None), default=None)
        return {"assets": assets, "sites": sites,
                "from": f"The sweep of {row.finished_at:%d %b %H:%M} UTC",
                "at": row.finished_at.isoformat()}
    if accepted is not None:
        s = accepted.summary or {}
        who = s.get("accepted_by") or "someone"
        return {"assets": s.get("assets"), "sites": s.get("sites"),
                "from": f"The count {who} accepted on {accepted.started_at:%d %b %H:%M} UTC",
                "at": accepted.started_at.isoformat()}
    return None


def run(session: Session, max_pages: int | None = None, on_progress=None) -> dict:
    client = build_client()
    try:
        # Refuse to collect against a partial view of the estate.
        gate = preflight(client, strict=max_pages is None,
                         reference=estate_reference(session))
        log.info(
            "preflight: %s assets, %s sites, full_visibility=%s",
            gate["assets_visible"], gate["sites_visible"], gate["full_visibility"],
        )

        group_index, group_sizes = build_group_index(client)
        decided_by: list[str] = []
        plane_index = build_plane_index(client, group_index, decided_by)
        log.info("product plane decided by: %s", "; ".join(decided_by) or "nothing matched")
        tag_index = build_tag_index(client)
        # One exposure record per console asset, for the VM pages' asset
        # cache (vm/rapid7_assets.py): built here because this sweep already
        # reads every record the Insight cloud reader used to fetch.
        exposure: dict[int, dict] = {}

        # Stream, never accumulate: the records are ~160 MB of JSON and holding
        # them as parsed dicts to sort out site membership afterwards would cost
        # several times that in memory. Rows are cheap, so build them on first
        # sight and correct the site afterwards.
        rows: list[dict] = []
        rows_by_asset: dict[int, list[dict]] = {}
        memberships: dict[int, set[str]] = defaultdict(set)
        site_sizes: dict[str, int] = defaultdict(int)

        for site_name, record in iter_site_assets(client, max_pages=max_pages,
                                                  on_progress=on_progress):
            asset_id = record.get("id")
            site_sizes[site_name] += 1
            if asset_id is not None:
                memberships[asset_id].add(site_name)
                if asset_id in rows_by_asset:
                    continue  # already built; this is a second site for it
            built = asset_rows(record, plane_index, site_name)
            rows.extend(built)
            if asset_id is not None:
                rows_by_asset[asset_id] = built
                exposure[asset_id] = exposure_record(record, tag_index, group_index,
                                                     group_sizes, plane_index)

        # A host in no site at all would silently vanish from an estate that is
        # replaced wholesale, so check against the console's own count and go
        # back for the strays rather than quietly under-report.
        expected = gate.get("assets_visible")
        strays = 0
        if max_pages is None and isinstance(expected, int) and len(rows_by_asset) < expected:
            log.warning(
                "site sweep placed %s of %s asset(s); paging /api/3/assets for the rest",
                f"{len(rows_by_asset):,}", f"{expected:,}",
            )
            for record in iter_assets(client, on_progress=on_progress):
                asset_id = record.get("id")
                if asset_id in rows_by_asset:
                    continue
                strays += 1
                built = asset_rows(record, plane_index, UNPLACED_SITE)
                rows.extend(built)
                if asset_id is not None:
                    rows_by_asset[asset_id] = built
                    exposure[asset_id] = exposure_record(record, tag_index, group_index,
                                                         group_sizes, plane_index)
            log.warning("%s asset(s) belong to no visible site", f"{strays:,}")

        assets_seen = len(rows_by_asset)
    finally:
        client.close()

    primary = choose_primary_sites(memberships, site_sizes)
    moved = 0
    for asset_id, built in rows_by_asset.items():
        site_name = primary.get(asset_id)
        if not site_name:
            continue
        for row in built:
            if row["site"] != site_name:
                row["site"] = site_name
                moved += 1
    log.info(
        "sites: %d visible, %s membership(s) over %s asset(s), %d row(s) re-sited",
        len(site_sizes), f"{sum(site_sizes.values()):,}", f"{assets_seen:,}", moved,
    )

    # Split shared hostnames BEFORE the plane pass, which reasons per hostname.
    rows, split_names = _disambiguate_hostnames(rows)
    if split_names:
        log.info("%s hostname(s) covered more than one machine; split by address",
                 split_names)

    rows = _normalise_planes(rows)

    # After the hostname and plane passes, so the key is the final identity.
    rows, duplicates = _drop_duplicate_rows(rows)
    if duplicates:
        log.info("%s duplicate software row(s) dropped - the console holds "
                 "more than one record for some machines", f"{duplicates:,}")

    coverage = derive_coverage(rows)
    # After the hostname passes: these rows are keyed on the final names.
    memberships_rows = site_memberships(rows_by_asset, memberships)

    # EVERY seeded asset goes. An earlier version of this job kept the mock
    # product plane "until Checkmarx exists", which produced the one outcome
    # this board must never have: real and invented hosts side by side in the
    # same table, indistinguishable on screen, both counted in the same
    # percentages. A smaller real estate is worth more than a larger mixed one.
    #
    # The product plane is now whatever the console's production tags say it is.
    # If that is too small, the fix is better tags, not synthetic hosts.
    #
    # SCOPED, and this matters for the next integration. The delete used to read
    # `source_system != SOURCE_SYSTEM`, i.e. "remove everything that is not
    # mine" - which was only correct while Rapid7 was the sole real source. The
    # first Checkmarx import would have been silently destroyed by the next
    # console sweep. A job may replace its own rows and purge seeded ones; it
    # may never delete another integration's.
    session.execute(delete(Asset).where(Asset.source_system.like(f"{SEED_PREFIX}%")))
    session.execute(delete(Asset).where(Asset.source_system == SOURCE_SYSTEM))
    session.bulk_insert_mappings(Asset, rows)

    session.execute(delete(Coverage))
    session.bulk_insert_mappings(Coverage, coverage)

    # Replaced wholesale with the assets, from the same sweep. Leaving stale
    # memberships behind would show a site that no longer exists.
    session.execute(delete(AssetSite))
    session.bulk_insert_mappings(AssetSite, memberships_rows)
    session.commit()

    hosts = session.execute(
        select(func.count(func.distinct(Asset.hostname)))
        .where(Asset.source_system == SOURCE_SYSTEM)
    ).scalar() or 0

    summary = {
        # What the estate gate saw: the next sweep's reference is taken from it.
        "preflight": {k: gate.get(k) for k in (
            "assets_visible", "sites_visible", "assets_expected", "sites_expected",
            "reference_from")},
        "assets_from_console": assets_seen,
        "hosts_stored": hosts,
        "software_rows": len(rows),
        "duplicate_rows_dropped": duplicates,
        "coverage_pairs": len(coverage),
        "site_memberships": len(memberships_rows),
        "sites_with_hosts": len({m["site"] for m in memberships_rows}),
        "fingerprintable": sum(1 for c in coverage if c["can_fingerprint"]),
        # Which groups and tags put hosts on the product plane, by name.
        "product_plane_from": decided_by,
        "product_plane_assets": len(plane_index),
        "asset_groups_read": len(group_sizes),
        "uncovered_hosts": session.execute(
            select(func.count(func.distinct(Asset.hostname))).where(
                Asset.source_system == SOURCE_SYSTEM,
                Asset.credentialed_scan.is_(False),
                Asset.agent_present.is_(False),
            )
        ).scalar() or 0,
    }
    # A partial sweep (max_pages) would shrink every VM page's estate, so only
    # a full one replaces the asset cache. Its failure is reported, not raised:
    # the estate above is already stored.
    if max_pages is None:
        for asset_id, record in exposure.items():
            set_site(record, primary.get(asset_id) or UNPLACED_SITE)
        try:
            summary["exposure_cache"] = publish_exposure(list(exposure.values()))
        except Exception as exc:  # noqa: BLE001
            log.exception("asset exposure cache not written")
            summary["exposure_cache"] = {"error": str(exc)[:200]}

    log.info("inventory: %s", summary)
    return summary


def _vm_modules():
    """The VM half's flat modules; on sys.path once the app has mounted it,
    put there here too so the sweep works on its own (CLI, tests)."""
    import sys

    from app.vm_mount import VM_DIR

    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import cache  # noqa: E402
    import rapid7_assets  # noqa: E402
    import trends  # noqa: E402
    import uk_scope  # noqa: E402

    return cache, rapid7_assets, trends, uk_scope


def exposure_record(record: dict, tag_index: dict[int, dict[str, list[str]]],
                    group_index: dict[int, list[str]] | None = None,
                    group_sizes: dict[str, int] | None = None,
                    plane_index: dict[int, str] | None = None) -> dict:
    """The VM pages' record of one console asset (rapid7_assets.from_console);
    its site is set once the sweep has chosen it (set_site)."""
    _, rapid7_assets, _, _ = _vm_modules()
    asset_id = record.get("id")
    return rapid7_assets.from_console(
        record, tags=tag_index.get(asset_id),
        groups=(group_index or {}).get(asset_id), group_sizes=group_sizes,
        plane=(plane_index or {}).get(asset_id, Plane.CORPORATE.value))


def set_site(record: dict, site: str) -> None:
    record["site"] = site
    if not record.get("location"):
        record["location"] = [site]


def publish_exposure(records: list[dict]) -> dict:
    """Write the VM pages' asset cache: UK/IE only, one record per machine,
    and the day's Rapid7 trend point (rapid7_assets.publish). The region
    roster comes from the NinjaOne stage, which runs before this one."""
    cache, rapid7_assets, trends, uk_scope = _vm_modules()
    _, ninja_devices = cache.load("ninja_devices")
    _, out_of_region = cache.load(uk_scope.OUT_OF_REGION_KEY)
    return rapid7_assets.publish(records, ninja_devices, out_of_region, cache.save,
                                 trends.on_rapid7)


JOB_NAME = "inventory"


class SweepProgress:
    """Where the sweep has got to, on its own job_run row, for the Collection
    page: site 7 of 18, page 2 of 3, 812 assets so far -- and, when the console
    is slow to answer, since when it has been waiting (a page can sit for
    minutes with nothing on screen to say so otherwise).

    Written through its own short session, not the sweep's: the sweep holds
    its rows in memory until the end, and its own session must not commit
    anything half-way. Best-effort -- a progress note never fails a sweep.
    """

    def __init__(self, run_id: int):
        self.run_id = run_id
        self.state = {"site": None, "sites": None, "site_name": None, "page": None,
                      "pages": None, "assets": 0, "asking_since": None, "retry": None}

    def __call__(self, event: dict) -> None:
        kind = event.get("event")
        s = self.state
        if kind == "site":
            s.update(site=event.get("site"), sites=event.get("sites"),
                     site_name=event.get("name"), page=None, pages=None, retry=None)
        elif kind == "asking":
            s.update(page=event.get("page"), pages=event.get("pages") or s["pages"],
                     asking_since=_utcnow().isoformat(), retry=None)
        elif kind == "retry":
            s.update(retry=event.get("size"), asking_since=_utcnow().isoformat())
        elif kind == "page":
            s.update(pages=event.get("pages") or s["pages"], asking_since=None, retry=None,
                     assets=s["assets"] + int(event.get("records") or 0))
        self._save()

    def _save(self) -> None:
        from app.db import session_scope

        try:
            with session_scope() as other:
                row = other.get(JobRun, self.run_id)
                if row is not None and row.status == "running":
                    row.summary = {"progress": dict(self.state)}
        except Exception:
            log.debug("could not record sweep progress", exc_info=True)


def run_and_store(session: Session, trigger: str = "manual", **kwargs) -> dict:
    """`run`, with the sweep written to job_run.

    Without this there was no record anywhere of when the estate was last
    pulled. Every other stage logs a run; the one that decides how many hosts
    exist did not, so "how old is the inventory" had no answer but the console
    scan dates - which measure something else entirely (when Rapid7 last looked
    at a host, not when we last asked Rapid7).
    """
    from app.jobs.reconcile import _json_safe, _utcnow

    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(),
                    status="running")
    session.add(record)
    session.commit()
    try:
        summary = run(session, on_progress=SweepProgress(record.id), **kwargs)
        record.status = "ok"
    except Exception as exc:
        log.exception("inventory sweep failed")
        record.status = "error"
        record.error = str(exc)[:300]
        failed = {"error": record.error}
        # The gate's numbers, so the Collection page can show the refusal and
        # offer to accept it without asking the console again.
        if isinstance(exc, EstateRefused):
            failed["estate_refused"] = exc.report
        raise
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(summary if record.status == "ok" else failed)
        session.commit()
    return summary


if __name__ == "__main__":  # python -m app.jobs.inventory
    import argparse

    parser = argparse.ArgumentParser(description="Pull the estate from Rapid7")
    parser.add_argument("--pages", type=int, default=None,
                        help="limit pages (testing); omit for a full sweep")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from app.db import init_db, session_scope

    from app.core.heavyjob import heavy_job, holder

    init_db()
    with heavy_job("inventory") as got:
        if not got:
            print(f"not started: {holder() or 'another heavy job'} is running "
                  f"(they contend for this machine, not for the console)")
            raise SystemExit(1)
        with session_scope() as s:
            for key, value in run_and_store(s, max_pages=args.pages).items():
                print(f"{key:>22}: {value:,}" if isinstance(value, int) else f"{key:>22}: {value}")
