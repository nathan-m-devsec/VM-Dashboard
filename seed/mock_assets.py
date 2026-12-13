"""Mock inventory for demo mode: the fictional Acme estate.

Real (public) feeds plus a mock inventory is the whole trick: the board behaves
realistically without touching a real system. Deterministic (fixed RNG seed) so
the numbers on the board are stable between runs and a screenshot stays true.

Everything here is fictional. Acme is a made-up organisation with offices in
the UK, the US and Ireland, a production plane in the cloud and a little kit in
a colocation site. Host names follow `<city>-<region>-<NNNN>` (`edi-uk-0007`),
and every address comes from the RFC 5737 documentation ranges, one /24 per
region, so nothing here can collide with a real network.

Load it with `python -m seed.mock_assets` (EW_MOCK_INVENTORY=true shows the
"Mock data" badge). WHEN THIS IS REPLACED by the Rapid7 (+ Checkmarx)
collectors, only this file changes. The asset / coverage / advisory_coverage
table shapes stay put.
"""
from __future__ import annotations

import csv
import itertools
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import (
    AdvisoryCoverage,
    Asset,
    Coverage,
    Plane,
    Referral,
    Vendor,
)

SEED = 20260901
# Hosts per region. Each region has one RFC 5737 /24 (ADDRESS_BLOCKS), so no
# region may exceed 254 hosts.
SITES = {"UK": 250, "US": 230, "IE": 120}            # 600 hosts
UNSCANNED = {"UK": 18, "US": 16, "IE": 8}            # 42 with no scanner and no agent
PRODUCT_PLANE_SHARE = 0.27                            # ~73% corporate / 27% product

# RFC 5737 documentation ranges: fictional by definition.
ADDRESS_BLOCKS = {"UK": "192.0.2", "US": "198.51.100", "IE": "203.0.113"}

# Rapid7-style site names (Asset.site holds one per host). Offices by region;
# the production plane in its cloud VLAN; network and storage kit in the colo.
REGION_SITES = {
    "UK": "Internal - UK Offices",
    "US": "Internal - US Offices",
    "IE": "Demo Internal - Ireland Offices",
}
PRODUCT_SITE = "VLAN - Example Region A - Shared Prod"
COLO_SITE = "Demo External - Hosting"

WATCHLIST_CSV = Path(__file__).with_name("watchlist.csv")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)



# ---------------------------------------------------------------- software profiles
# (vendor, product, host_count, versions or None, source_system, scan behaviour)
# host_count is DISTINCT HOSTS; a host can carry more than one product row, which
# is why the footprints add up to more than 600.

# Every seeded row is prefixed so it can NEVER be mistaken for the real thing.
#
# It used to write "checkmarx" - the same string a real Checkmarx One import
# would carry. Mock and live rows would have been indistinguishable in the
# table, in the provenance label on the wall, and to any job trying to replace
# one without destroying the other. A prefix is the whole guarantee.
SEED_PREFIX = "seed-"

FOOTPRINTS = [
    # vendor, product, hosts, versions, source, credentialed, agent, scan_age_hours
    # `hosts` is documentation; the actual host sets come from ALLOCATION below.
    ("Microsoft", "Windows Server", 280,
     ["10.0.20348.2402", "10.0.20348.1970", "10.0.17763.5576", "10.0.14393.6796", None],
     "rapid7-eu", True, True, 6),
    ("Apache", "Tomcat", 180,
     ["9.0.85", "9.0.71", "10.1.19", "10.1.7", "8.5.98", "8.5.87", None],
     "rapid7-eu", True, True, 8),
    ("Red Hat", "Enterprise Linux", 80,
     ["9.4", "9.2", "8.8", "8.6"],
     "rapid7-eu", True, True, 10),
    ("Red Hat", "Kernel", 80,
     ["5.14.0-427.13.1", "5.14.0-284.30.1", "4.18.0-513.9.1", "4.18.0-477.27.1"],
     "rapid7-eu", True, True, 10),
    ("PaperCut", "NG/MF", 80,
     ["22.1.3", "22.1.6", "22.0.12", "20.1.7", None],
     "rapid7-eu", True, False, 14),
    ("VMware", "vCenter Server", 4,
     ["8.0.2", "8.0.1", "7.0.3"],
     "rapid7-eu", True, True, 9),
    ("Oracle", "Database", 10,
     ["19.21.0", "19.19.0"],
     "device42", False, False, 900),
    ("Cisco", "IOS XR", 12,
     [None],                      # Device42 knows they exist; nothing fingerprints them
     "device42", False, False, None),
    ("Jenkins", "Jenkins", 8,
     ["2.440.1", "2.426.3"],
     "rapid7-eu", True, False, 20),
    ("Atlassian", "Jira", 6,
     ["9.12.4"],
     "device42", False, False, 480),   # scanned, but 20 days ago -> stale
    ("Pure Storage", "Purity", 6,
     [None],
     "device42", False, False, None),
    ("Kubernetes", "Kubernetes", 4,
     ["1.28.4", "1.27.9"],
     "checkmarx", False, True, 26),
]

# Products that live on the product/production plane rather than corporate IT.
PRODUCT_PLANE_PRODUCTS = {"Tomcat", "Kubernetes", "Jenkins"}

# Explicit host-index allocation over the 600-host pool.
#
# Every host index must appear at least once, or hosts vanish from the estate;
# overlaps are intentional and are how one host runs Windows *and* PaperCut.
# Ranges are half-open [start, stop).
ALLOCATION: dict[tuple[str, str], list[tuple[int, int]]] = {
    ("Microsoft", "Windows Server"): [(0, 280)],
    ("Red Hat", "Enterprise Linux"): [(280, 360)],
    ("Red Hat", "Kernel"):           [(280, 360)],     # same hosts as the platform
    ("Apache", "Tomcat"):            [(360, 540)],
    # Print servers: the 24 hosts nothing else claims, plus 56 Windows hosts.
    ("PaperCut", "NG/MF"):           [(576, 600), (0, 56)],
    ("VMware", "vCenter Server"):    [(60, 64)],
    ("Oracle", "Database"):          [(280, 290)],     # databases on the RHEL estate
    # Dedicated appliance hosts - a router is not also a Windows server.
    ("Cisco", "IOS XR"):             [(540, 552)],
    ("Pure Storage", "Purity"):      [(552, 558)],
    ("Kubernetes", "Kubernetes"):    [(558, 562)],
    ("Jenkins", "Jenkins"):          [(562, 570)],
    ("Atlassian", "Jira"):           [(570, 576)],
}

# The product/production plane: the Tomcat estate the product runs on, plus the
# clusters and CI controllers. ~27% of hosts.
PRODUCT_PLANE_RANGES = [(360, 510), (558, 570)]

# Kit that lives in the colocation site rather than an office.
COLO_PRODUCTS = {("Cisco", "IOS XR"), ("Pure Storage", "Purity")}


# ---------------------------------------------------------------- product SBOM
# Stands in for the Checkmarx One SBOM export, which is deferred pending
# credentials. It declares WHICH dependencies the product carries, not which
# build is deployed - so every row has version=None on purpose.
#
# That single detail is why the product plane answers so much worse than the
# corporate one: an SBOM can say "this package is not ours", but it cannot say
# "the copy we run is patched". Do not add versions here to flatter the number.

PRODUCT_SBOM = {
    "pip": [
        "langchain", "litellm", "transformers", "mcp", "vllm", "llama-index",
        "requests", "urllib3", "django", "flask", "sqlalchemy", "cryptography",
        "pyyaml", "jinja2", "pillow",
    ],
    "npm": [
        "react", "axios", "lodash", "express", "webpack", "next", "@langchain/core",
    ],
}

# The application hosts the SBOM is attached to. Inside PRODUCT_PLANE_RANGES, so
# the host count and the site split are unchanged.
SBOM_HOST_RANGE = (360, 366)


# ---------------------------------------------------------------- coverage
# What the toolset can SEE. "*" is the vendor default. This is the table that
# separates "we looked and it is not here" from "we cannot see it either way".

COVERAGE_ROWS = [
    # vendor, product, can_fingerprint, scanner, notes
    ("Microsoft", "*", True, "Rapid7 InsightVM",
     "Credentialed Windows scans enumerate installed software and patch level"),
    ("VMware", "*", True, "Rapid7 InsightVM", "vCenter and ESXi fingerprinted over API"),
    ("Kubernetes", "*", True, "Checkmarx / cluster API", "Cluster version read from the API"),
    ("Atlassian", "*", True, "Rapid7 InsightVM",
     "Fingerprintable, but the Atlassian scan template has not run inside the window"),
    ("PaperCut", "*", True, "Rapid7 InsightVM", "Server build resolved from the install path"),
    ("Apache", "*", True, "Rapid7 InsightVM", "Tomcat build resolved from server.info"),
    ("Jenkins", "*", True, "Rapid7 InsightVM", "Controller version read from the HTTP header"),

    # Red Hat: the platform is fingerprinted, the wider RPM set is not. Coverage
    # is per-product precisely so this distinction can be stated rather than fudged.
    ("Red Hat", "*", False, "Rapid7 InsightVM",
     "No credentialed Linux scan template; individual RPMs are not enumerated"),
    ("Red Hat", "Enterprise Linux", True, "Rapid7 InsightVM", "Platform release detected"),
    ("Red Hat", "Kernel", True, "Rapid7 InsightVM", "Running kernel NVR reported by the agent"),

    # The product plane's only real source. It can prove a package is NOT a
    # declared dependency; it cannot prove the deployed copy is patched.
    ("pip", "*", True, "Checkmarx One SBOM",
     "Declared Python dependencies enumerated; deployed build not resolvable"),
    ("npm", "*", True, "Checkmarx One SBOM",
     "Declared JavaScript dependencies enumerated; deployed build not resolvable"),

    ("Cisco", "*", False, None, "No credentialed scan and no agent on network devices"),
    # Fingerprintable in principle - the scanner knows Oracle products. The
    # reason we cannot answer is that these hosts carry no credentialed scan
    # inside the window, which is NOT_SCANNED, not OUTSIDE_TOOLSET. The two
    # unknowns have different fixes: one needs a scan, the other needs a tool.
    ("Oracle", "*", True, "Rapid7 InsightVM",
     "Supported by the scanner, but the Oracle hosts have no credentialed scan in 37 days"),
    ("Pure Storage", "*", False, None, "Storage arrays are outside the scanner scope"),
    ("Veeam", "*", False, None, "Backup platform is not fingerprinted"),
]


# ---------------------------------------------------------------- advisory feeds vs estate
# feed_wired=False here is the RHEL-shaped gap the Intake view names out loud.

ADVISORY_COVERAGE = [
    # vendor, footprint_label, footprint_count, wired, url, notes
    ("Red Hat", "80 hosts", 80, True,
     "https://access.redhat.com/hydra/rest/securitydata/csaf.json",
     "WIRED IN THIS BUILD. Previously unwired - this is the gap that lost RHSA coverage"),
    ("Cisco", "12 devices", 12, False, None,
     "openVuln API needs a free Cisco.com account and OAuth2 - deferred to the access register"),
    ("Oracle", "10 hosts", 10, False, None,
     "Quarterly CPU is published as HTML only; no machine-readable feed wired"),
    ("Pure Storage", "6 arrays", 6, False, None, "No public advisory feed identified"),
    ("Veeam", "DR platform", 0, False, None,
     "Advisories behind a support login; not wired"),
    ("Microsoft", "280 hosts", 280, True,
     "https://services.nvd.nist.gov/rest/json/cves/2.0", "Via NVD CPE match"),
    ("VMware", "4 hosts", 4, True,
     "https://services.nvd.nist.gov/rest/json/cves/2.0", "Via NVD CPE match"),
    ("Kubernetes", "4 clusters", 4, True,
     "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json",
     "Official Kubernetes CVE feed"),
    ("Atlassian", "6 hosts", 6, True,
     "https://services.nvd.nist.gov/rest/json/cves/2.0", "Via NVD CPE match"),
    ("PaperCut", "80 servers", 80, True,
     "https://services.nvd.nist.gov/rest/json/cves/2.0", "Via NVD CPE match"),
    ("Apache", "180 hosts", 180, True,
     "https://services.nvd.nist.gov/rest/json/cves/2.0", "Via NVD CPE match"),
    ("Jenkins", "CI", 8, True,
     "https://www.jenkins.io/security/advisories/rss.xml", "Vendor RSS"),
]


# ---------------------------------------------------------------- referrals
# Demo referrals this file used to seed. No longer seeded: they showed on a
# live board as if the team had raised them. Kept only so the routes can leave
# out the copies still sitting in older databases.

SEEDED_REFERRALS = [
    ("Model provider missing from the sub-processor list", "Legal + Product", "open", 0),
    ("Langflow RCE actively exploited - do we run it anywhere?", "Platform Ops", "no_response", 4),
    ("Indirect prompt injection affects our agent inputs", "Product Security", "acknowledged", 6),
    ("OWASP LLM Top 10 - excessive agency now #3", "AI Platform", "no_response", 11),
    ("MCP tool poisoning and rug pulls", "Platform Ops", "acknowledged", 13),
    ("EU AI Act Art.50 transparency now in force", "Legal + Product", "actioned", 28),
]


# ---------------------------------------------------------------- generation


def _hostnames(rng: random.Random) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Distinct hosts per region, and each host's (RFC 5737) address."""
    prefixes = {
        "UK": ["edi", "lds", "nwc"],
        "US": ["sea", "den", "bos"],
        "IE": ["dub", "cor"],
    }
    hosts: dict[str, list[str]] = {}
    addresses: dict[str, str] = {}
    for region, count in SITES.items():
        if count > 254:
            raise AssertionError(f"{region}: {count} hosts do not fit one /24")
        names = []
        for i in range(count):
            p = prefixes[region][i % len(prefixes[region])]
            name = f"{p}-{region.lower()}-{i:04d}"
            names.append(name)
            addresses[name] = f"{ADDRESS_BLOCKS[region]}.{i + 1}"
        rng.shuffle(names)
        hosts[region] = names
    return hosts, addresses


def _os_release(vendor: str, product: str, version: str | None) -> str | None:
    """The console-style OS string a host's platform row implies."""
    if (vendor, product) == ("Microsoft", "Windows Server"):
        build = (version or "").split(".")[2:3]
        names = {"20348": "2022", "17763": "2019", "14393": "2016"}
        year = names.get(build[0]) if build else None
        return f"Microsoft Windows Server {year}" if year else "Microsoft Windows Server"
    if (vendor, product) == ("Red Hat", "Enterprise Linux"):
        return f"Red Hat Enterprise Linux {version}" if version else "Red Hat Enterprise Linux"
    return None


def _indices(ranges: list[tuple[int, int]]) -> list[int]:
    return [i for start, stop in ranges for i in range(start, stop)]


def build_assets() -> list[dict]:
    rng = random.Random(SEED)
    by_site, addresses = _hostnames(rng)

    # One flat, shuffled host pool. Index position is what ALLOCATION addresses,
    # so the same seed always produces the same estate.
    pool = [(h, site) for site, names in by_site.items() for h in names]
    rng.shuffle(pool)

    product_hosts = {pool[i][0] for i in _indices(PRODUCT_PLANE_RANGES)}
    colo_hosts = {pool[i][0] for (v, p) in COLO_PRODUCTS for i in _indices(ALLOCATION[(v, p)])}

    def site_of(hostname: str, region: str) -> str:
        if hostname in colo_hosts:
            return COLO_SITE
        if hostname in product_hosts:
            return PRODUCT_SITE
        return REGION_SITES[region]

    # Blindness is a property of the HOST, not of one software row, and
    # UNSCANNED is the total. Some hosts are already uncovered because nothing
    # in the toolset fingerprints what they run - routers, storage arrays, the
    # stale Jira box. Those count towards it; the remainder is topped up per
    # region.
    assigned: dict[str, list[tuple[bool, bool]]] = {}
    for vendor, product, _c, _v, _s, cred, agent, _a in FOOTPRINTS:
        for idx in _indices(ALLOCATION[(vendor, product)]):
            assigned.setdefault(pool[idx][0], []).append((cred, agent))

    inherently_blind = {h for h, cov in assigned.items() if all(not c and not a for c, a in cov)}

    unscanned: set[str] = set(inherently_blind)
    for site, target in UNSCANNED.items():
        shortfall = target - sum(1 for h in by_site[site] if h in inherently_blind)
        if shortfall <= 0:
            continue
        candidates = (h for h in by_site[site] if h not in inherently_blind)
        for hostname in itertools.islice(candidates, shortfall):
            unscanned.add(hostname)

    now = _utcnow()
    rows: list[dict] = []

    for vendor, product, _count, versions, source, cred, agent, age_h in FOOTPRINTS:
        for idx in _indices(ALLOCATION[(vendor, product)]):
            hostname, region = pool[idx]
            blind = hostname in unscanned
            version = rng.choice(versions) if versions else None
            scanned_at = None
            if age_h is not None and not blind:
                scanned_at = now - timedelta(hours=age_h + rng.random() * 6)
            rows.append(
                {
                    "hostname": hostname,
                    "ip_address": addresses[hostname],
                    "site": site_of(hostname, region),
                    "plane": (
                        Plane.PRODUCT.value if hostname in product_hosts
                        else Plane.CORPORATE.value
                    ),
                    "vendor": vendor,
                    "product": product,
                    # A host nothing fingerprints has no build string, by definition.
                    "version": None if blind else version,
                    "source_system": SEED_PREFIX + ("device42" if blind else source),
                    "last_scanned_at": scanned_at,
                    "agent_present": False if blind else agent,
                    "credentialed_scan": False if blind else cred,
                }
            )

    rows.extend(_sbom_rows(pool, product_hosts, unscanned, now, addresses))

    # One OS string per host, from its platform row, on every row of that host.
    os_by_host: dict[str, str] = {}
    for r in rows:
        release = _os_release(r["vendor"], r["product"], r["version"])
        if release:
            os_by_host.setdefault(r["hostname"], release)
    for r in rows:
        r["os_release"] = os_by_host.get(r["hostname"])

    _check_allocation(rows, pool)
    return rows


def _sbom_rows(
    pool: list[tuple[str, str]],
    product_hosts: set[str],
    unscanned: set[str],
    now: datetime,
    addresses: dict[str, str],
) -> list[dict]:
    """Declared product dependencies, one row per package per application host."""
    out: list[dict] = []
    for idx in range(*SBOM_HOST_RANGE):
        hostname, _region = pool[idx]
        # A host nothing covers stays uncovered. Attaching a credentialed SBOM
        # row here would quietly shrink the blind-spot count, which is the one
        # number on the wall that must not be flattered.
        if hostname in unscanned:
            continue
        for ecosystem, packages in PRODUCT_SBOM.items():
            for package in packages:
                out.append(
                    {
                        "hostname": hostname,
                        "ip_address": addresses[hostname],
                        # Application hosts are on the product plane.
                        "site": PRODUCT_SITE if hostname in product_hosts else REGION_SITES[_region],
                        "plane": (
                            Plane.PRODUCT.value if hostname in product_hosts
                            else Plane.CORPORATE.value
                        ),
                        "vendor": ecosystem,
                        "product": package,
                        # The SBOM declares the dependency, not the deployed build.
                        "version": None,
                        "source_system": SEED_PREFIX + "checkmarx",
                        "last_scanned_at": now - timedelta(hours=7),
                        "agent_present": False,
                        "credentialed_scan": True,
                    }
                )
    return out


def _check_allocation(rows: list[dict], pool: list[tuple[str, str]]) -> None:
    """A host with no software row silently disappears from the estate. Catch it here."""
    covered = {r["hostname"] for r in rows}
    missing = [h for h, _ in pool if h not in covered]
    if missing:
        raise AssertionError(
            f"{len(missing)} host(s) have no software row - ALLOCATION does not "
            f"cover the pool (first: {missing[:3]})"
        )


# ---------------------------------------------------------------- watchlist


def load_watchlist() -> list[dict]:
    """seed/watchlist.csv -> vendor rows. Columns: name, aliases, touches, tier, owner_team[, category]."""
    if not WATCHLIST_CSV.exists():
        return []
    out = []
    with WATCHLIST_CSV.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            name = (row.get("name") or "").strip()
            if not name:
                continue
            aliases = [a.strip() for a in (row.get("aliases") or "").split(",") if a.strip()]
            try:
                tier = int((row.get("tier") or "3").strip())
            except ValueError:
                tier = 3
            out.append(
                {
                    "name": name,
                    "aliases": aliases,
                    "touches": (row.get("touches") or "").strip(),
                    "tier": tier,
                    "owner_team": (row.get("owner_team") or "").strip(),
                    "category": (row.get("category") or "").strip() or None,
                }
            )
    return out


# ---------------------------------------------------------------- persistence


def seed_home_inventory() -> int:
    """Give the private demo's scanner-backed pages the fictional inventory."""
    from app.config import HOME_DEMO
    from app.jobs.inventory import _vm_modules

    if not HOME_DEMO:
        return 0

    cache, rapid7_assets, _, uk_scope = _vm_modules()
    cache_key = "rapid7_assets"
    with cache.refresh_lock(cache_key) as acquired:
        if not acquired or cache.stat(cache_key)[1]:
            return 0

        scoped_prefixes = tuple(f"{ADDRESS_BLOCKS[region]}." for region in uk_scope.IN_SCOPE_COUNTRIES)
        by_host = {}
        for row in build_assets():
            if not row["ip_address"].startswith(scoped_prefixes):
                continue
            hostname = row["hostname"]
            if hostname not in by_host:
                by_host[hostname] = rapid7_assets.from_console(
                    {"hostName": hostname, "ip": row["ip_address"], "os": row["os_release"]},
                    site=row["site"], plane=row["plane"],
                )
                by_host[hostname]["synthetic"] = True
            asset = by_host[hostname]
            asset["has_agent"] = asset["has_agent"] or row["agent_present"]
            if row["last_scanned_at"]:
                assessed = row["last_scanned_at"].replace(tzinfo=timezone.utc).isoformat()
                asset["last_assessed"] = max(asset["last_assessed"] or assessed, assessed)

        cache.save(cache_key, list(by_host.values()))
        return len(by_host)


def seed_all(session: Session, reset: bool = True) -> dict[str, int]:
    """Idempotent. Returns a count per table for the CLI to print."""
    if reset:
        session.execute(delete(Asset))
        session.execute(delete(Coverage))
        session.execute(delete(AdvisoryCoverage))
        session.execute(delete(Referral))

    assets = build_assets()
    session.bulk_insert_mappings(Asset, assets)

    session.bulk_insert_mappings(
        Coverage,
        [
            {"vendor": v, "product": p, "can_fingerprint": c, "scanner": s, "notes": n}
            for v, p, c, s, n in COVERAGE_ROWS
        ],
    )

    session.bulk_insert_mappings(
        AdvisoryCoverage,
        [
            {
                "vendor": v, "footprint_label": fl, "footprint_count": fc,
                "feed_wired": w, "feed_url": u, "notes": n,
            }
            for v, fl, fc, w, u, n in ADVISORY_COVERAGE
        ],
    )

    # Watchlist is upserted rather than reset, so vendor_match rows survive.
    existing = {v.name for v in session.execute(select(Vendor)).scalars()}
    new_vendors = [v for v in load_watchlist() if v["name"] not in existing]
    if new_vendors:
        session.bulk_insert_mappings(Vendor, new_vendors)

    session.commit()

    hosts = len({a["hostname"] for a in assets})
    return {
        "asset_rows": len(assets),
        "hosts": hosts,
        "coverage": len(COVERAGE_ROWS),
        "advisory_coverage": len(ADVISORY_COVERAGE),
        "vendors_added": len(new_vendors),
    }


if __name__ == "__main__":  # python -m seed.mock_assets
    from app.db import init_db, session_scope

    init_db()
    with session_scope() as s:
        counts = seed_all(s)
    for k, v in counts.items():
        print(f"{k:>20}: {v:,}")
