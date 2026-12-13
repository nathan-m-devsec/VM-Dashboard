"""Red Hat Security Data API - the RHEL gap, wired.

This is the collector the whole build exists to justify. A RHSA is published
here the moment Red Hat issues it, free and unauthenticated. Nothing has to
write a news article first.

Uses the CSAF advisory index (`csaf.json`), which lists released package NVRs
per advisory. Those NVRs are what turn "RHEL is affected" into "this host is
below the fixed build".
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta

import httpx

from app.collectors.base import Collector, RawItem, parse_dt
from app.collectors import rpm
from app.config import settings

BASE = "https://access.redhat.com/hydra/rest/securitydata"
ADVISORIES = f"{BASE}/csaf.json"

# kernel-0:5.14.0-427.42.1.el9_4.x86_64  ->  name, epoch, version, release, arch
NVR = re.compile(
    r"^(?P<name>[A-Za-z0-9._+-]+?)-(?:(?P<epoch>\d+):)?"
    r"(?P<version>[0-9][^-]*)-(?P<release>[^-]+?)\.(?P<arch>[a-z0-9_]+)$"
)
EL = re.compile(r"\.el(\d+)(?:_(\d+))?")

# Package names worth surfacing as a product in their own right. Anything else
# is rolled up under the RHEL platform.
NOTABLE = {
    "kernel", "kernel-rt", "glibc", "openssl", "openssh", "httpd", "nginx",
    "bind", "sudo", "systemd", "podman", "runc", "container-tools", "firefox",
    "thunderbird", "java-17-openjdk", "java-11-openjdk", "python3", "postgresql",
    "mariadb", "curl", "libxml2", "grub2", "kpatch",
}


class RedHatCollector(Collector):
    name = "Red Hat Security Data"
    lane = "vendor_advisory"
    kind = "api"
    url = ADVISORIES

    def fetch(self) -> list[RawItem]:
        after = (datetime.utcnow() - timedelta(days=max(settings.collect_window_days, 1))).date()
        payload = self.get(
            ADVISORIES, params={"after": after.isoformat(), "per_page": 200}
        )

        items: list[RawItem] = []
        for adv in payload:
            rhsa = adv.get("RHSA")
            if not rhsa:
                continue
            packages = adv.get("released_packages") or []
            products = self._products(packages)
            cves = adv.get("CVEs") or []
            severity = (adv.get("severity") or "").title()
            headline = self._headline(products, packages)

            items.append(
                RawItem(
                    external_id=rhsa,
                    title=f"{rhsa} - {severity} - {headline} on Red Hat Enterprise Linux",
                    summary=(
                        f"Red Hat published {rhsa} ({severity or 'unrated'}) covering "
                        f"{len(cves)} CVE(s) across {len(packages)} package build(s): "
                        f"{self._named(products, packages)}. "
                        "Arrived from the Red Hat Security Data API, not from a news feed."
                    ),
                    url=f"https://access.redhat.com/errata/{rhsa}",
                    published_at=parse_dt(adv.get("released_on")),
                    cve_id=cves[0] if cves else None,
                    extra={
                        "vendor": "Red Hat",
                        "product": sorted(products)[0] if products else "Enterprise Linux",
                        "advisory_id": rhsa,
                        "severity": severity,
                        "cves": cves,
                        "products": sorted(products),
                        "fixed_by_product": self._fixed_versions(packages),
                        # Per-package ranges: what actually reaches a host.
                        "affected_ranges": self._ranges(packages),
                        "rhel_majors": sorted(self._majors(packages)),
                        "origin": "redhat",
                    },
                )
            )

        return items

    # ---------------------------------------------------------------- parsing

    @staticmethod
    def _parsed(packages: list[str]) -> list[re.Match]:
        # The CSAF index writes a module build with its stream after the arch,
        # "ipa-client-0:4.9.13-21.module+el8.10.0+25041+701625f4.3.x86_64::idm:DL1";
        # unread, 151 advisories counted as missing from the index.
        return [m for m in (NVR.match(p.split("::", 1)[0]) for p in packages) if m]

    @classmethod
    def _products(cls, packages: list[str]) -> set[str]:
        names = {m.group("name") for m in cls._parsed(packages)}
        notable = {n for n in names if n in NOTABLE}
        return {_label(n) for n in notable} or {"Enterprise Linux"}

    @classmethod
    def _majors(cls, packages: list[str]) -> set[str]:
        out = set()
        for m in cls._parsed(packages):
            el = EL.search(m.group("release"))
            if el:
                out.add(el.group(1))
        return out

    @classmethod
    def _ranges(cls, packages: list[str]) -> list[dict]:
        """One affected range per package build. See collectors/rpm.py.

        Shared with the other RPM distributions rather than reimplemented:
        Red Hat, Amazon Linux, Fedora and Rocky all publish the same NVR shape,
        and a second copy of this parsing would drift from the first.
        """
        return rpm.ranges("Red Hat", packages)

    @classmethod
    def _fixed_versions(cls, packages: list[str]) -> dict[str, list[str]]:
        """product label -> fixed versions, one per RHEL major where possible."""
        out: dict[str, list[str]] = {}
        for m in cls._parsed(packages):
            name = m.group("name")
            if name not in NOTABLE:
                continue
            label = _label(name)
            version = m.group("version")
            release = m.group("release")
            el = EL.search(release)
            # Keep the el-suffix so same_release_line() can tell RHEL 8 from 9.
            fixed = f"{version}-{release.split('.el')[0]}" if el else version
            out.setdefault(label, [])
            if fixed not in out[label]:
                out[label].append(fixed)
        return {k: v[:8] for k, v in out.items()}

    @staticmethod
    def _sources(packages: list[str]) -> list[str]:
        """The source packages an advisory rebuilt: "mod_http2" for the 13
        mod_http2 / -debuginfo / -debugsource builds of RHSA-2026:98982."""
        return sorted({m.group("name") for m in RedHatCollector._parsed(packages)
                       if m.group("arch") == "src"})

    @classmethod
    def _named(cls, products: set[str], packages: list[str]) -> str:
        """What the summary says the advisory fixes. A package outside NOTABLE
        read "Enterprise Linux" - the RHSA for the Apache mod_http2 flaw
        (CVE-2026-119618) said "across 13 package build(s): Enterprise
        Linux." - so the source packages are named instead."""
        if products != {"Enterprise Linux"}:
            return ", ".join(sorted(products)[:6])
        sources = cls._sources(packages)
        if not sources:
            return "platform packages"
        return ", ".join(sources[:6]) + (f" (+{len(sources) - 6} more)" if len(sources) > 6 else "")

    @staticmethod
    def _headline(products: set[str], packages: list[str]) -> str:
        if products == {"Enterprise Linux"}:
            sources = RedHatCollector._sources(packages)
            if sources:
                more = f" (+{len(sources) - 3} more)" if len(sources) > 3 else ""
                return f"{', '.join(sources[:3])} security update{more}"
            return f"{len(packages)} platform package updates"
        listed = sorted(products)
        head = ", ".join(listed[:3])
        return f"{head} security update" + (f" (+{len(listed) - 3} more)" if len(listed) > 3 else "")


def _label(package_name: str) -> str:
    """kernel -> Kernel, java-17-openjdk -> Java 17 OpenJDK."""
    return " ".join(
        part.upper() if part.lower() in {"jdk", "ssl", "ssh"} else part.capitalize()
        for part in package_name.replace("-", " ").split()
    )


# ---------------------------------------------------------------- vendor CVSS

CVE_LIST = f"{BASE}/cve.json"
CVSS_BATCH = 100      # ids per request; the list endpoint answers 100 in ~1 s
log = logging.getLogger("exposurewall.collect")


def cvss3_scores(cve_ids: list[str], timeout: float | None = None
                 ) -> tuple[dict[str, tuple[float, str | None]], set[str]]:
    """Red Hat's own CVSS v3 score and vector for each CVE it has rated.

    The NVD's backlog leaves new CVEs unscored for weeks, and the board read
    "not scored" for a Linux kernel TCP flaw Red Hat rates 9.8 (CVE-2026-98432).
    Red Hat rates every CVE it ships a fix for, the day it ships.

    Returns (scores, the CVEs Red Hat was actually asked about). A CVE Red Hat
    does not rate is simply absent from the scores. Never raises: a failed
    batch is logged and left out of `asked`, so it is asked again next run.
    """
    out: dict[str, tuple[float, str | None]] = {}
    asked: set[str] = set()
    ids = sorted({c.upper() for c in cve_ids if c})
    with httpx.Client(timeout=timeout or settings.http_timeout, follow_redirects=True) as client:
        for i in range(0, len(ids), CVSS_BATCH):
            batch = ids[i:i + CVSS_BATCH]
            try:
                resp = client.get(CVE_LIST, params={"ids": ",".join(batch), "per_page": 1000})
                resp.raise_for_status()
                rows = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("Red Hat CVSS lookup failed for %d CVE(s): %s", len(batch), exc)
                continue
            asked.update(batch)
            for row in rows if isinstance(rows, list) else []:
                cve = str(row.get("CVE") or "").upper()
                try:
                    score = float(row.get("cvss3_score"))
                except (TypeError, ValueError):
                    continue
                if cve in batch and 0.0 <= score <= 10.0:
                    out[cve] = (score, row.get("cvss3_scoring_vector") or None)
    return out, asked


# ---------------------------------------------------------------- per-CVE records
#
# An RHSA lists the packages ONE fix shipped. A CVE can have several fixes, and
# packages Red Hat has not fixed at all. Red Hat's per-CVE record holds the
# whole picture for RHEL: every advisory that fixed it (affected_release) and
# every package it lists as affected, deferred or not affected, per release
# (package_state). With that, and the binary packages each of those advisories
# shipped (the CSAF index, asked by CVE), a RHEL host whose package list holds
# none of them can be called not affected - instead of "present, version
# unknown" because its operating-system entry reads "Enterprise Linux 9.8".
#
# 1,295 board rows (730 CVEs, ~23,600 host rows) sat at "version unknown" for
# that reason alone: RHSA-2026:98982 (Apache mod_http2,
# CVE-2026-119618) showed 34 RHEL hosts, none of which has mod_http2 installed.

CVE_RECORD = f"{BASE}/cve/{{cve}}.json"
# RHEL and its update streams (EUS, AUS, E4S, TUS, ELS): the release is the
# first number after the product. Other Red Hat products (JBoss, Satellite,
# OpenShift) ship RHEL-built packages too, but say nothing about RHEL itself.
# RHEL itself and its EUS/AUS/TUS/E4S/ELS streams - not RHEL AI
# ("enterprise_linux_ai:1"), which ships container images.
RHEL_CPE = re.compile(r"^cpe:/[ao]:redhat:(?:enterprise_linux|rhel)(?!_ai)[a-z0-9_]*:(\d+)", re.I)
# A container image an advisory shipped: nothing a host installs as a package.
CONTAINER_IMAGE = re.compile(r"@sha256:", re.I)
# Builds that carry none of the package's own code on a host.
_NOT_INSTALLED = re.compile(r"-(?:debuginfo|debugsource)$")
FIXED = "Fixed"
NOT_AFFECTED = "Not affected"


def _rows(value) -> list[dict]:
    """A list of objects from Red Hat's JSON, whatever shape it came in: the
    API writes a lone entry as the object itself rather than a list of one
    (a single affected_release read as its keys, and the whole lookup died).
    Anything that is not an object is dropped."""
    if isinstance(value, dict):
        value = [value]
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _json(response):
    """The body as JSON, unwrapped once more where Red Hat sent the record as
    a JSON string holding the JSON - CVE-2026-119618's own record came back
    that way a day after it was published."""
    import json

    body = response.json()
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            pass
    return body


def _names(value) -> list[str]:
    """released_packages as a list of strings, a lone one included."""
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _rhel_major(cpe: str | None) -> str | None:
    m = RHEL_CPE.match(str(cpe or ""))
    return m.group(1) if m else None


def _component(name: str | None) -> str:
    """"httpd:2.4/mod_http2" -> "mod_http2"; "nodejs:20" -> "nodejs"."""
    text = str(name or "").strip()
    if "/" in text:
        return text.rsplit("/", 1)[-1]
    return text.split(":", 1)[0]


# A module stream's build as a record names its fix: "idm:DL1-8100020261007070536.823393f5".
_MODULE_BUILD = re.compile(r"^([A-Za-z0-9_.+-]+):[^:\s]+-\d{8,}\.[0-9a-f]+$")


def _source_of(nevr: str | None) -> str:
    """"mod_http2-0:2.0.26-7.el9_9.1" -> "mod_http2"; a module stream's build
    ("idm:DL1-8100020261007070536.823393f5") -> the module, "idm"; a bare
    name stays."""
    text = str(nevr or "")
    module = _MODULE_BUILD.match(text)
    if module:
        return module.group(1)
    m = re.match(r"^(.+?)-(?:\d+:)?\d[^-]*-[^-]+$", text)
    return m.group(1) if m else text


def cve_record(cve: dict | None, advisories: list[dict] | None, now: datetime) -> dict:
    """Red Hat's account of one CVE for RHEL, small enough to store on the row.

    `cve` is the per-CVE JSON (None when Red Hat has no record: 404), and
    `advisories` the CSAF index entries for that CVE. Returns:

      found       Red Hat has a record at all.
      rhel        it says anything about RHEL (a fix or a package state).
      packages    every binary package name the RHEL-built fixes shipped,
                  lower case, debuginfo/debugsource left out.
      states      [{major, package, state}] per RHEL release: "Fixed" for a
                  release an advisory fixed, else Red Hat's fix_state
                  ("Affected", "Fix deferred", "Will not fix", "Not affected").
      advisories  the RHSAs the binaries came from.
      incomplete  advisories fixing RHEL that the index did not return, so
                  their binaries are unknown: nothing is cleared on this
                  record until it is asked again.
      details     Red Hat's own description of the flaw.
    """
    out = {"checked": now.isoformat(timespec="seconds"), "found": cve is not None}
    if cve is None:
        return out
    states: list[dict] = []
    fixing: set[str] = set()
    for row in _rows(cve.get("affected_release")):
        major = _rhel_major(row.get("cpe"))
        if not major:
            continue
        states.append({"major": major, "package": _source_of(row.get("package")), "state": FIXED})
        if row.get("advisory"):
            fixing.add(str(row["advisory"]))
    for row in _rows(cve.get("package_state")):
        major = _rhel_major(row.get("cpe"))
        if not major:
            continue
        states.append({"major": major, "package": _component(row.get("package_name")),
                       "state": str(row.get("fix_state") or "Unknown")})

    names: set[str] = set()
    seen: set[str] = set()
    for adv in _rows(advisories):
        rhsa = str(adv.get("RHSA") or "")
        # Every build the advisory shipped names a package, module builds
        # included: "nodejs-1:24.11.1-1.module+el8.10.0+23456+abcdef" carries
        # no ".el8" stream tag, and leaving those out marked 367 records
        # incomplete and their nodejs binaries unlisted.
        shipped = _names(adv.get("released_packages"))
        built = RedHatCollector._parsed(shipped)
        if not built:
            # Read, but nothing in it is an RPM on a host (container-image
            # advisories): seen, and no package names from it.
            if shipped and all(CONTAINER_IMAGE.search(p) for p in shipped):
                seen.add(rhsa)
            continue
        seen.add(rhsa)
        for m in built:
            name = m.group("name").lower()
            if m.group("arch") != "src" and not _NOT_INSTALLED.search(name):
                names.add(name)

    unique = {(s["major"], s["package"], s["state"]): s for s in states}
    out.update({
        "rhel": bool(unique),
        "packages": sorted(names)[:600],
        "states": sorted(unique.values(), key=lambda s: (s["major"], s["package"], s["state"]))[:200],
        "advisories": sorted(seen),
        "incomplete": sorted(fixing - seen),
        # The advisories that fixed RHEL itself: only their builds become
        # ranges (released_packages), not an OpenShift advisory's.
        "rhel_advisories": sorted(fixing),
        "details": " ".join(str(d) for d in (cve.get("details") or []))[:2000] or None,
    })
    return out


def released_packages(advisories: list[dict] | None, rhel: set[str] | None = None) -> list[str]:
    """Every RHEL-built package NVR the advisories shipped, for rpm.ranges():
    only those of the advisories in `rhel`, where given - the index asked by
    CVE returns every Red Hat product's advisories, OpenShift's among them."""
    out: list[str] = []
    for adv in _rows(advisories):
        if rhel is not None and str(adv.get("RHSA") or "") not in rhel:
            continue
        for p in _names(adv.get("released_packages")):
            m = NVR.match(p)
            if m and rpm.platform_of(m.group("release")):
                out.append(p)
    return out


class RedHatCveRecords(Collector):
    """Red Hat's per-CVE record for CVEs that reach RHEL hosts.

    Side data, not intake items: collect stores each record on its CVE row
    (collect._store_redhat_records) and merges the fixes' package ranges as an
    RHSA's are, and the resolver clears a RHEL host holding none of the
    packages (confidence.redhat_clears). Asked for by id, a rotating BATCH per
    collection: see collect._rhel_cves_to_record for which and when."""

    name = "Red Hat records for RHEL CVEs"
    lane = "vendor_advisory"
    kind = "api"
    url = f"{BASE}/cve/"
    # About 0.7 s a CVE (2,133 asked in 25 min): 400 is under five
    # minutes a collection, and the first backlog drains in about six. The
    # rows this exists for (OS entry only, 830 CVEs) go first, most hosts
    # first, so they are through in three.
    BATCH = 400
    # Run only when there is something to ask for, like NvdKevRecords.
    ON_DEMAND = True
    produces_items = False

    def __init__(self, cve_ids: list[str] | None = None, client=None, pick=None):
        self.cve_ids = list(cve_ids or [])
        self._client = client
        # Called at fetch time for the ids, when given: collect builds every
        # collector before any runs, and this morning's RHSAs must be in it.
        self._pick = pick
        # cve id -> (record, RHEL package NVRs the fixes shipped)
        self.records: dict[str, tuple[dict, list[str]]] = {}

    def fetch(self) -> list[RawItem]:
        from app.collectors.base import CollectorError

        if self._pick is not None:
            self.cve_ids = list(self._pick() or [])
        now = datetime.utcnow()
        failed = 0
        client = self._client or httpx.Client(
            timeout=settings.http_timeout, follow_redirects=True,
            headers={"User-Agent": settings.user_agent})
        try:
            for cve_id in self.cve_ids:
                try:
                    r = client.get(CVE_RECORD.format(cve=cve_id))
                    if r.status_code == 404:
                        self.records[cve_id] = (cve_record(None, None, now), [])
                        continue
                    r.raise_for_status()
                    cve = _json(r)
                    if not isinstance(cve, dict):
                        raise ValueError("not a CVE record")
                    advisories: list[dict] = []
                    # The index is asked only where an advisory fixed RHEL:
                    # a record of package states alone ships no binaries.
                    if any(_rhel_major(x.get("cpe")) for x in _rows(cve.get("affected_release"))):
                        a = client.get(ADVISORIES, params={"cve": cve_id, "per_page": 1000})
                        a.raise_for_status()
                        advisories = _json(a) or []
                    rec = cve_record(cve, advisories, now)
                    self.records[cve_id] = (rec, released_packages(
                        advisories, set(rec.get("rhel_advisories") or [])))
                except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
                    # Asked again next run: one bad answer is not the feed down.
                    failed += 1
                    log.warning("Red Hat record for %s: %s", cve_id, exc)
        finally:
            if self._client is None:
                client.close()
        if self.cve_ids and failed == len(self.cve_ids):
            raise CollectorError(f"Red Hat answered none of {len(self.cve_ids)} record request(s)")
        log.info("Red Hat records: %d of %d CVE(s)", len(self.records), len(self.cve_ids))
        return []
