"""
Rapid7 assets - one record per machine, from the on-prem console
================================================================

The exposure / identity lane, NOT patch state: how exposed each machine is
(vulnerability counts, risk score), when Rapid7 last assessed it, its owner,
criticality and location tags, and whether it has an agent. Patch state comes
from NinjaOne.

Not pulled from the Insight cloud API: the console's own asset records carry
every field it gives, and the estate sweep (app/jobs/inventory.py) already
reads all of them each refresh, so it builds these records as it goes (from_console) and writes
them here (publish). One Rapid7 credential, the console's; no cloud key.

Every view, export, trend and AI tool reads the cache written by publish(),
so scoping to UK/IE and merging a machine's repeat records happen there,
once, before the write.
"""

import re
from datetime import datetime, timedelta, timezone

import uk_scope

# The dashboard's one Rapid7 estate: the UK console. "eu" is the key every
# cache name, URL parameter and stored record already uses.
INSTANCES = {"eu": {"region": "UK & Ireland"}}
DEFAULT_INSTANCE = "eu"

# The estate this dashboard describes. An asset NinjaOne places outside these
# countries is not ours to report on here, however it got onto the console.
IN_SCOPE_REGION = "UK & Ireland"

# Cache key: the name every existing cache file already uses.
CACHE_KEY = "rapid7_assets"





# NinjaOne is the authority for which region an asset really belongs to (its org
# encodes the country: "Acme Corporate <CC> - ..."). We use it to decide scope,
# because an asset can carry the wrong region's agent — a US/CA box running the EU
# agent reports into the EU tenant and would otherwise be counted as UK exposure.
# `instance` stays the raw source.
_CC2REGION = {"UK": "UK & Ireland", "IE": "UK & Ireland", "US": "US & Canada", "CA": "US & Canada"}


def _org_region(org):
    cc = uk_scope.country(org)          # the org-naming pattern lives in one place
    return _CC2REGION.get(cc) if cc else None


def _short_host(name):
    return str(name or "").split(".")[0].strip().lower()


def _ninja_region_map(ninja_devices):
    """hostname -> true region, from NinjaOne's org naming."""
    nmap = {}
    for d in (ninja_devices or []):
        r = _org_region(d.get("org"))
        if not r:
            continue
        for m in (d.get("match_names") or [_short_host(d.get("name"))]):
            if m:
                nmap[m] = r
    return nmap


def drop_out_of_region(assets, ninja_devices, out_of_region=None, in_scope=IN_SCOPE_REGION):
    """Return (kept, dropped) — UK-scope enforcement.

    The EU tenant is not the same thing as the UK estate. A US or Canadian machine
    running the EU agent reports into this tenant, and counting it would inflate UK
    exposure with hosts no UK analyst can act on.

    `out_of_region` is the ROSTER of hostnames NinjaOne placed outside the estate,
    recorded at collection time (uk_scope.OUT_OF_REGION_KEY). It has to be the
    exclusion source, and `ninja_devices` cannot be:

        the NinjaOne cache is itself filtered to UK/IE, so the US devices whose
        presence proves an asset is foreign have already been removed from it.
        Deriving the exclusion from it therefore finds nothing, and every US
        machine in the tenant is silently relabelled "UK & Ireland" — worse than
        leaving it out of scope, because now the board asserts it is in scope.

    `ninja_devices` is still used, for the opposite purpose: positively confirming
    the region of hosts it does know about.

    An asset in neither is KEPT. Absence from NinjaOne is not evidence of being
    foreign, and silently dropping unknown hosts would hide exposure rather than
    scope it."""
    nmap = _ninja_region_map(ninja_devices)
    excluded = {_short_host(h) for h in (out_of_region or []) if h}
    kept, dropped = [], 0
    for a in assets:
        host = _short_host(a.get("host_name"))
        true_region = nmap.get(host)
        if host in excluded or (true_region and true_region != in_scope):
            dropped += 1
            continue
        a["region"] = true_region or a.get("region") or in_scope
        a["region_corrected"] = False
        kept.append(a)
    return kept, dropped


def _hardware_id(asset):
    """The machine's SMBIOS UUID as Rapid7 recorded it (identifier source
    CSPRODUCT). It survives an agent reinstall; the agent's own id does not."""
    for i in asset.get("identifiers") or []:
        if i.get("source") == "CSPRODUCT" and i.get("id"):
            return str(i["id"]).strip().upper()
    return None


# How long an older record of a machine still describes it, measured back from
# the machine's newest record: the 7 days after which the board calls a scan
# stale (settings.stale_scan_hours in the app, which this package cannot read).
CURRENT_FOR_HOURS = 168


def _assessed(asset):
    try:
        t = datetime.fromisoformat(str(asset.get("last_assessed") or ""))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _keep(records):
    """Which of one machine's Rapid7 records stands for it, the others merged
    away. `records` are 2+ normalised assets with the same short host name and
    hardware UUID.

    The worst of the records still current, so a machine's exposure is never
    understated. A new agent's first assessment can be partial. Exclude records
    assessed more than CURRENT_FOR_HOURS before the newest so findings from an
    expired agent cannot override a current assessment. For otherwise equal
    records, prefer the newest assessment."""
    floor = datetime.min.replace(tzinfo=timezone.utc)
    dated = [(t, r) for r in records if (t := _assessed(r))]
    if dated:
        newest = max(t for t, _ in dated)
        window = timedelta(hours=CURRENT_FOR_HOURS)
        records = [r for t, r in dated if newest - t <= window]
    return max(records, key=lambda r: (r.get("risk_score") or 0,
                                       r.get("critical_vulns") or 0,
                                       r.get("total_vulns") or 0,
                                       _assessed(r) or floor))


def one_per_machine(assets):
    """One record per machine where Rapid7 holds several. Returns (assets,
    records merged away).

    Reinstalling the agent makes a new Rapid7 asset and leaves the old one
    behind. Non-persistent virtual desktops can accumulate duplicate records
    for the same reason.
Same short name AND same hardware UUID is one machine. A
    shared name alone is not: the six AWS servers named demo-cloud-web have six
    UUIDs and six instance ids, and stay six. Order is kept, so a merged
    machine stands where its first record was."""
    order, groups = [], {}
    for a in assets:
        hw = _hardware_id(a)
        key = (_short_host(a.get("host_name")), hw) if hw and a.get("host_name") else None
        if key is None:
            order.append(a)
        elif key in groups:
            groups[key].append(a)
        else:
            groups[key] = [a]
            order.append(key)
    out, merged = [], 0
    for item in order:
        records = groups[item] if isinstance(item, tuple) else [item]
        if len(records) == 1:
            out.append(records[0])
            continue
        # A record merged once already carries its own count; keep the total.
        older = sum(1 + (r.get("older_records") or 0) for r in records) - 1
        kept = {**_keep(records), "older_records": older}
        # Where it sits is the machine's, not one record's: every record's
        # groups, and product if any record is (the safer reading).
        if any(r.get("asset_groups") for r in records):
            kept["asset_groups"] = list(dict.fromkeys(
                g for r in records for g in r.get("asset_groups") or []))
        if any(r.get("plane") == "product" for r in records):
            kept["plane"] = "product"
        out.append(kept)
        merged += len(records) - 1
    return out, merged


# ------------------------------------------------------------ from the console

# Console tag types the asset records carry as fields (owner, criticality,
# location). Sites are not tags on the console: the sweep passes the asset's
# primary site.
TAG_TYPES = ("owner", "criticality", "location")
_AGENT_SOURCES = ("R7 Agent", "Endpoint Agent")


_CRITICALITY = ("very low", "low", "medium", "high", "very high")


def _criticality_rank(name):
    try:
        return _CRITICALITY.index(str(name or "").strip().lower())
    except ValueError:
        return -1


def _last_assessed(record):
    """The newest scan or agent upload in the asset's history, as an ISO time:
    when Rapid7 last assessed it for vulnerabilities. Exception events in the
    history are not assessments."""
    dates = [h.get("date") for h in record.get("history") or []
             if h.get("type") in ("SCAN", "AGENT-IMPORT") and h.get("date")]
    return max(dates) if dates else None


# Asset groups true of most of the estate, or that list an issue rather than a
# place ("All Devices", "Chrome Issues", "Assets hosting obsolete software",
# "Risk Score is 1,000,000 or higher"): every host is in ten of them, so as
# chips they would say nothing. The rest -- domain, VLAN, OS, client, host,
# prod -- are where a machine sits, and are shown.
_CATCH_ALL_GROUP = re.compile(
    r"^(all |internal - all|assets hosting|obsolete software|asset risk score|aa - )"
    r"|issues$|\bstale\b|no (critically|criticality|location|owner) tag", re.I)


def where_it_sits(groups, sizes=None):
    """The asset groups worth showing for one machine, most specific first."""
    sizes = sizes or {}
    keep = [g for g in groups or [] if g and not _CATCH_ALL_GROUP.search(g)]
    return sorted(set(keep), key=lambda g: (sizes.get(g, 0), g))


def from_console(record, site=None, tags=None, instance=DEFAULT_INSTANCE,
                 groups=None, group_sizes=None, plane=None):
    """One console asset record (/api/3/assets or a site's assets) in the shape
    the cloud reader wrote, so no view, export, trend or AI tool changes.

    `tags`: {"owner": [...], "criticality": [...], "location": [...]} for this
    asset (inventory.build_tag_index). `groups`: its console asset groups
    (inventory.build_group_index); `plane`: product or corporate, decided by
    them (inventory.build_plane_index). `rapid7_id` is the console's asset id,
    which the triage drawer's console lookup takes directly."""
    tags = tags or {}
    fp = record.get("osFingerprint") or {}
    counts = record.get("vulnerabilities") or {}
    ids = [{"id": i.get("id"), "source": i.get("source")} for i in record.get("ids") or []]
    sources = [i["source"] for i in ids if i.get("source")]
    history_agent = any(h.get("type") == "AGENT-IMPORT" for h in record.get("history") or [])
    host = record.get("hostName") or next(iter(record.get("hostNames") or []), {}).get("name")
    return {
        "instance": instance,
        "region": INSTANCES[instance]["region"],
        "host_name": host,
        "ip": record.get("ip"),
        "os": fp.get("product") or record.get("os"),
        "os_name": fp.get("product") or record.get("os"),
        "os_family": fp.get("family"),
        "os_type": fp.get("type"),
        "last_assessed": _last_assessed(record),
        "critical_vulns": counts.get("critical", 0) or 0,
        "severe_vulns": counts.get("severe", 0) or 0,
        "moderate_vulns": counts.get("moderate", 0) or 0,
        "total_vulns": counts.get("total", 0) or 0,
        "exploits": counts.get("exploits", 0) or 0,
        "malware_kits": counts.get("malwareKits", 0) or 0,
        "risk_score": round(record.get("riskScore") or 0),
        # A host with two owner tags: the more specific (the smaller tag;
        # inventory.build_tag_index orders them). Two criticality tags: the
        # higher, so a machine is never shown as less critical than it is.
        "owner": next(iter(tags.get("owner") or []), None),
        "criticality": max(tags.get("criticality") or [None], key=_criticality_rank),
        # LOCATION tags where present; else the site, so the column and
        # filter are never empty (as the cloud reader did with SITE tags).
        "location": list(tags.get("location") or []) or ([site] if site else []),
        "site": site,
        "rapid7_id": record.get("id"),
        "identifiers": ids,
        "id_sources": sources,
        "has_agent": any(s in _AGENT_SOURCES for s in sources) or history_agent,
        "asset_groups": where_it_sits(groups, group_sizes),
        "plane": plane,
    }


def publish(assets, ninja_devices, out_of_region, save, on_saved=None):
    """Scope to UK/IE, merge each machine's repeat records, and write the cache
    every view reads. `save(key, assets)` writes it (cache.save); `on_saved`
    takes the kept assets (trends.on_rapid7). Returns the counts.

    Nothing to keep is refused, not written: an empty cache would empty every
    VM page, and yesterday's is the better answer."""
    kept, dropped = drop_out_of_region(list(assets), ninja_devices, out_of_region)
    if not kept:
        raise ValueError("no Rapid7 assets to write; the previous cache is kept")
    kept, merged = one_per_machine(kept)
    save(CACHE_KEY, kept)
    if on_saved is not None:
        on_saved(kept)
    return {"count": len(kept), "out_of_region_dropped": dropped, "repeat_records_merged": merged}
