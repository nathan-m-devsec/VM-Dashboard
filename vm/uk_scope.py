"""UK-only scope, in one place.

This dashboard reports on the UK & Ireland estate. The systems it reads do not:
NinjaOne's EU instance holds the US and Canadian workstations too, Rapid7's EU
tenant collects whatever reports into it (including a US box running the EU
agent), and even the configured Rapid7 console has a handful of US-named hosts in its
findings. "UK only" is therefore something this code has to DO, not something
the sources hand us.

Two rules, applied everywhere:

  1. NinjaOne's org name is the authority on a device's country. It encodes it
     ("Acme Corporate US - Windows Workstations") and nothing else we read does.
  2. A device we cannot place is KEPT. Absence from NinjaOne is not evidence of
     being foreign, and a filter that silently drops unknown hosts hides
     exposure instead of scoping it. Only a positive out-of-region match drops
     anything.

Rule 2 is why the out-of-region hostnames are cached as their own roster at
collection time (see ninja_patches.fetch_ninja_inventory). Once the NinjaOne
cache has been filtered to UK/IE, "US" and "never seen" are indistinguishable
in it — so the exclusions have to be written down while we can still tell them
apart.
"""
from __future__ import annotations

import re

# The estate this dashboard covers.
IN_SCOPE_COUNTRIES = ("UK", "IE")

# The cache key holding the short hostnames NinjaOne placed outside that estate.
OUT_OF_REGION_KEY = "ninja_out_of_region"


def country(org: str | None) -> str | None:
    """Country code out of a NinjaOne org name, or None if it does not name one."""
    m = re.search(r"Acme Corporate\s+([A-Za-z]{2})", org or "")
    return m.group(1).upper() if m else None


def in_scope(org: str | None) -> bool:
    """Is this org part of the estate this dashboard covers?

    An org naming no country is in scope. Ninja's naming is a convention, not a
    schema; a new org that breaks the pattern should surface as data to look at,
    not vanish from the backlog.
    """
    c = country(org)
    return c is None or c in IN_SCOPE_COUNTRIES


def short(name: str | None) -> str:
    """Hostname down to the comparable part: no domain, no case."""
    return str(name or "").split(".")[0].strip().lower()


def filter_sweep(payload: dict, out_of_region) -> dict:
    """Drop out-of-region devices from a console sweep, in place-ish.

    A sweep result is vulnerability-shaped, not asset-shaped: each finding
    carries the list of devices it was seen on. Dropping the whole finding
    because one US box has it would lose real UK exposure, so the DEVICE list is
    filtered and `device_count` recomputed; a finding left with no UK device at
    all is then dropped, because it no longer describes this estate.

    Returns a new dict; the caller's cached payload is not mutated.
    """
    out = {short(h) for h in (out_of_region or [])}
    if not out:
        return payload

    kept_vulns = []
    for v in payload.get("vulns") or []:
        before = v.get("devices") or []
        devices = [d for d in before if short(d.get("host")) not in out]
        if before and not devices:
            continue                       # every host was out of region
        v = dict(v, devices=devices)
        # `devices` is a capped sample; `device_count` is the true fleet total,
        # so it is REDUCED by what we dropped rather than replaced by the length
        # of the sample -- which would silently under-report a widespread finding
        # as affecting only the handful of hosts we happened to store.
        if v.get("device_count") is not None:
            v["device_count"] = max(len(devices), v["device_count"] - (len(before) - len(devices)))
        kept_vulns.append(v)

    return dict(payload, vulns=kept_vulns)


_ADDRESS = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _host_key(name) -> str:
    text = str(name or "").strip().lower()
    return text if _ADDRESS.match(text) else short(text)


def one_row_per_host(payload: dict) -> dict:
    """Drop a host's repeat rows under one finding.

    The console holds some machines as two asset records, and a sweep lists the
    finding once per record, so a sizeable share of a sweep's rows can be the
    same host and path again -- and the Findings view would count more host
    pairs than the Solutions view (fix_groups, one per host) does. A host's
    second install path stays as its own row; `device_count`
    drops by every row past the first per host, so it counts hosts. A host is
    its short name, as fix_groups counts it ("ACMEUK-LAP-DEMO-711" and
    "ACMEUK-LAP-DEMO-711.local" are one); an address stays whole."""
    kept_vulns = []
    for v in payload.get("vulns") or []:
        before = v.get("devices") or []
        seen, devices = set(), []
        for d in before:
            key = (_host_key(d.get("host")), d.get("path"))
            if key not in seen:
                seen.add(key)
                devices.append(d)
        hosts = len({k[0] for k in seen})
        if hosts == len(before):
            kept_vulns.append(v)
            continue
        v = dict(v, devices=devices)
        if v.get("device_count") is not None:
            v["device_count"] = max(hosts, v["device_count"] - (len(before) - hosts))
        kept_vulns.append(v)
    return dict(payload, vulns=kept_vulns)
