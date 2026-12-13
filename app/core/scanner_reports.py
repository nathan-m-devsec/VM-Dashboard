"""Which host/CVE pairs Rapid7's own checks report as vulnerable.

Published fixes and installed versions may leave a finding unresolved even
when a scanner has a verdict.

So for the hosts the dashboard could NOT decide, and only those, Rapid7's
report decides: reported means vulnerable, labelled as Rapid7's, never mixed
with a version match. A host the dashboard decided keeps its own verdict, which
is also what keeps the reconcile cross-check (app/jobs/reconcile.py) honest: it
compares Rapid7 with the dashboard's per-host version verdicts, never with
this.

Two Rapid7 sources, both refreshed by the full refresh: the per-host verdicts
reconcile stores (external_verdict) and the console sweeps' findings (the VM
caches). Rapid7 reports almost only "vulnerable", so this can raise an unknown
to vulnerable but never call anything not affected. Too old to describe the
estate (MAX_AGE_HOURS), it is not used at all.

A sweep keeps at most SWEEP_HOST_CAP host names per check
(vm/rapid7_console._DEVICE_CAP) beside the true count. Where Rapid7 counted more hosts than ANY of its sources
names - the sweep's 200, or reconcile's per-host verdicts, which often name the
rest - a host it did not name may still have the CVE, so a count built from
the names is a floor: CVE-2026-100202, 555 hosts in Rapid7, 195 named, 53 on
the board. `unnamed` says so, and by how many at most.
"""
from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.hostnames import short_host as _short

log = logging.getLogger("exposurewall.scanner")

MAX_AGE_HOURS = 72

# How many host names a sweep stores per check: vm/rapid7_console._DEVICE_CAP,
# said here for the board's own wording (tests/test_labels_cap_floors.py
# keeps the two equal).
SWEEP_HOST_CAP = 1000

# Rapid7's check titles name the product they test, which is what a finding
# decided by Rapid7 alone should be labelled with: NVD files CVE-2024-3596
# (Blast-RADIUS) under "Brocade SANnav" only, and a GitHub advisory filed
# CVE-2026-88088 under "GitHub Advisory" - Rapid7 says krb5 on Rocky Linux,
# and Microsoft SQL Server.
_TITLE_CVE = re.compile(r"^(?P<head>.*?)[\s:(]*\bCVE-\d{4}-\d{4,}\b[\s:)]*(?P<tail>.*)$")
_DISTRIBUTIONS = ("rocky linux", "red hat", "ubuntu", "amazon linux", "debian",
                  "alma linux", "almalinux", "oracle linux", "suse", "centos")
_IMPACT = re.compile(r"\s+(remote code execution|elevation of privilege|information disclosure|"
                     r"denial of service|security feature bypass|spoofing|tampering|"
                     r"vulnerabilit(y|ies)|security update)\b.*$", re.I)
# Titles that name a patch bundle or a setting, not the software: "Java CPU
# October 2021 Oracle Java SE vulnerability", "Oracle Security Alert: Java
# vulnerability", "TLS/SSL Server is enabling the BEAST attack" - shown as
# the products of 3,900 elsewhere reports.
_BUNDLES = ((re.compile(r"^(java cpu \w+ \d{4}\b|oracle security alert:\s*java\b)", re.I), "Oracle Java SE"),
            (re.compile(r"^tls/ssl server\b", re.I), "TLS/SSL server settings"))


def rapid7_label(title: str | None) -> str | None:
    """The product a Rapid7 check title names: "Microsoft SQL Server: CVE-...: ..."
    -> "Microsoft SQL Server"; "Rocky Linux: CVE-...: krb5 (...)" -> "krb5 (Rocky
    Linux)"; "Microsoft CVE-...: Microsoft SQL Server Integration Services Remote
    Code Execution Vulnerability" -> "Microsoft SQL Server Integration Services"."""
    text = str(title or "").strip()
    if not text:
        return None
    for pattern, name in _BUNDLES:
        if pattern.match(text):
            return name
    m = _TITLE_CVE.match(text)
    if m:
        head, tail = m.group("head").strip(" :("), m.group("tail").strip()
        if head.lower() in _DISTRIBUTIONS:
            package = re.split(r"[:(]", tail, maxsplit=1)[0].strip()
            return f"{package} ({head})" if package else head
        label = head if head and head.lower() != "microsoft" else tail.split(":", 1)[0]
    else:
        label = text.split(":", 1)[0]
    label = _IMPACT.sub("", label.split(":", 1)[0]).strip()
    label = re.sub(r"^(MFSA\d{4}-\d+|APSB\d+-\d+)\s+", "", label)
    words = label.split()
    if len(words) > 1 and words[0].lower() == words[1].lower():
        label = " ".join(words[1:])
    return label[:80] or None
_MEMO_S = 600
_memo: dict[tuple, tuple[float, "ScannerReports | None"]] = {}


class ScannerReports:
    """(short host, CVE) -> the product names Rapid7's checks gave."""

    def __init__(self, pairs: dict[tuple[str, str], set], as_of: datetime | None,
                 capped: dict[str, list[tuple[str, int, int]]] | None = None,
                 titles: dict[str, list[tuple[str, str]]] | None = None,
                 feeds: dict[str, tuple[datetime | None, dict]] | None = None):
        self.pairs = pairs
        self.as_of = as_of
        # Each source's own pairs and time, kept apart for the CVE drawer:
        # "verdicts" (reconcile) and "sweep" (the console). The two can name
        # different hosts at different times (a sweep naming demo-mac-02 and
        # demo-mac-03, the later verdicts demo-mac-01 and demo-mac-02), so a count from one
        # feed alone must not read as the combined count being wrong.
        self.feeds = feeds or {}
        # CVE -> [(product prefix, check title)] from the sweeps.
        self.titles = titles or {}
        # CVE -> [(product, hosts named, hosts in all)] for checks the sweep
        # counted more hosts on than it kept names for.
        self.capped = capped or {}
        self._hosts_by_cve: dict[str, dict[str, set]] | None = None
        self._unnamed_memo: dict[tuple, tuple[int, int] | None] = {}

    @property
    def as_of_text(self) -> str:
        return self.as_of.strftime("%Y-%m-%d") if self.as_of else "unknown date"

    def reported(self, hostname: str, cve) -> bool:
        """Does Rapid7 report this CVE on this host, for this CVE's product?

        A Chromium CVE Rapid7 raised on Edge says nothing about Chrome on the
        same host: the product must agree, by the same rule reconcile uses."""
        products = self.pairs.get((_short(hostname), str(cve.cve_id).upper()))
        if not products:
            return False
        from app.jobs.reconcile import _same_product

        return any(_same_product(cve, p) for p in products)

    def unnamed(self, cve) -> tuple[int, int] | None:
        """(hosts Rapid7 names, hosts in all) when a sweep counted this CVE, for
        this CVE's product, on more hosts than any Rapid7 source names; else None.

        "Names" counts both sources: CVE-2026-113341 (Chrome) was capped at 196
        names of 483, yet reconcile's verdicts named 480 - three unnamed, not
        287."""
        cve_id = str(cve.cve_id).upper()
        entries = self.capped.get(cve_id)
        if not entries:
            return None
        key = (cve_id, cve.vendor, cve.product)
        if key in self._unnamed_memo:
            return self._unnamed_memo[key]
        from app.jobs.reconcile import _same_product

        total = max((t for product, _named, t in entries if _same_product(cve, product)), default=0)
        result = None
        if total:
            hosts = self._hosts_of(cve_id)
            same = {p: _same_product(cve, p) for ps in hosts.values() for p in ps}
            named = sum(1 for ps in hosts.values() if any(same[p] for p in ps))
            if named < total:
                result = (named, total)
        self._unnamed_memo[key] = result
        return result

    def label_for(self, cve) -> str | None:
        """The product Rapid7's own check for this CVE names, or None."""
        entries = self.titles.get(str(cve.cve_id).upper())
        if not entries:
            return None
        from app.jobs.reconcile import _same_product

        for product, title in entries:
            if _same_product(cve, product):
                label = rapid7_label(title)
                if label:
                    return label
        return None

    def products_for(self, cve) -> set[str]:
        """Every product name Rapid7 gives a report of this CVE, any host.
        From the per-CVE index: a scan of every pair (1.5 million) per CVE made
        the accuracy check's comparison of every CVE take 15 minutes."""
        return {p for ps in self._hosts_of(str(cve.cve_id).upper()).values() for p in ps if p}

    def _hosts_of(self, cve_id: str) -> dict[str, set]:
        if self._hosts_by_cve is None:
            self._hosts_by_cve = {}
            for (host, cid), products in self.pairs.items():
                self._hosts_by_cve.setdefault(cid, {})[host] = products
        return self._hosts_by_cve.get(cve_id) or {}

    def products_by_host(self, cve) -> dict[str, set]:
        """Short host -> the products Rapid7's checks name this CVE under."""
        return dict(self._hosts_of(str(cve.cve_id).upper()))

    def hosts_reporting(self, cve) -> set[str]:
        """Short names of every host Rapid7 reports this CVE on, for this CVE's
        product - whether or not the inventory lists the product there."""
        hosts = self._hosts_of(str(cve.cve_id).upper())
        if not hosts:
            return set()
        from app.jobs.reconcile import _same_product

        same = {p: _same_product(cve, p) for ps in hosts.values() for p in ps}
        return {h for h, ps in hosts.items() if any(same[p] for p in ps)}

    def elsewhere(self, cve) -> dict[str, set[str]]:
        """Hosts Rapid7 reports this CVE on under ANOTHER product's check:
        short host -> those checks' product prefixes.

        A library's CVE is found where the library is carried. Rapid7 raises
        Brotli's CVE-2026-111497 under its Node.js and Visual Studio checks, on
        67 hosts with no Brotli package; Spring4Shell under "spring", Microsoft
        365's CVEs under "microsoft-office". Every one was ruled another product
        and counted nowhere on the board: 21,196 host/CVE pairs over 447 CVEs,
        ten of them on KEV. Reconcile still never compares them
        with our verdict on the CVE's own product: a carried copy is not a
        second opinion on the rows we matched."""
        hosts = self._hosts_of(str(cve.cve_id).upper())
        if not hosts:
            return {}
        from app.jobs.reconcile import _same_product

        same = {p: _same_product(cve, p) for ps in hosts.values() for p in ps}
        out = {}
        for host, products in hosts.items():
            others = {p for p in products if p and not same[p]}
            if others:
                out[host] = others
        return out

    def product_label(self, cve, prefix: str) -> str:
        """What Rapid7's check under `prefix` calls its product: "Node.js" for
        "nodejs", from the check's title where a sweep carried one."""
        for product, title in self.titles.get(str(cve.cve_id).upper(), ()):
            if product == prefix:
                label = rapid7_label(title)
                if label:
                    return label
        words = re.split(r"[-_\s]+", str(prefix or "").strip())
        return " ".join(w[:1].upper() + w[1:] for w in words if w) or "another product"

    def elsewhere_summary(self, cve, hosts) -> str:
        """"Node.js 55, Microsoft Visual Studio 12": the other products Rapid7
        names on these hosts, by how many hosts each."""
        where = self.elsewhere(cve)
        per: dict[str, set] = {}
        for h in hosts:
            for prefix in where.get(h, ()):
                per.setdefault(self.product_label(cve, prefix), set()).add(h)
        ranked = sorted(per.items(), key=lambda kv: (-len(kv[1]), kv[0].lower()))
        return ", ".join(f"{label} {len(hs)}" for label, hs in ranked[:6])

    def by_feed(self, cve) -> dict[str, tuple[datetime | None, set[str]]]:
        """Every host each source reports this CVE on, under this CVE's
        product or another's (elsewhere): {feed: (as of, short host names)}.
        The drawer counts both, so it lists both."""
        cve_id = str(cve.cve_id).upper()
        out = {}
        for feed, (at, pairs) in self.feeds.items():
            out[feed] = (at, {h for (h, cid), ps in pairs.items() if cid == cve_id and ps})
        return out

    def reported_hosts(self, assets, cve) -> list[str]:
        seen, out = set(), []
        for a in assets:
            if a.hostname not in seen:
                seen.add(a.hostname)
                if self.reported(a.hostname, cve):
                    out.append(a.hostname)
        return out


def load(session: Session, *, now: datetime | None = None) -> ScannerReports | None:
    """Both sources, or None when there is nothing recent enough to use."""
    from app.models import ExternalVerdict

    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    verdicts_at = session.execute(func.max(ExternalVerdict.collected_at).select()).scalar()
    sweep_found, sweep_at = _sweep()
    key = (verdicts_at, sweep_at)
    hit = _memo.get(key)
    if hit and time.time() - hit[0] < _MEMO_S:
        return hit[1]

    pairs: dict[tuple[str, str], set] = {}
    capped: dict[str, list[tuple[str, int, int]]] = {}
    titles: dict[str, list[tuple[str, str]]] = {}
    feeds: dict[str, tuple[datetime | None, dict]] = {}
    times = []
    if verdicts_at and now - verdicts_at <= timedelta(hours=MAX_AGE_HOURS):
        times.append(verdicts_at)
        own = feeds.setdefault("verdicts", (verdicts_at, {}))[1]
        for host, cve_id, product in session.execute(
                select(ExternalVerdict.hostname, ExternalVerdict.cve_id,
                       ExternalVerdict.their_product)
                .where(ExternalVerdict.status == "vulnerable")).all():
            pairs.setdefault((_short(host), cve_id.upper()), set()).add(product)
            own.setdefault((_short(host), cve_id.upper()), set()).add(product)
    sweep_time = _parse(sweep_at)
    if sweep_found and sweep_time and now - sweep_time <= timedelta(hours=MAX_AGE_HOURS):
        times.append(sweep_time)
        own = feeds.setdefault("sweep", (sweep_time, {}))[1]
        from app.collectors.rapid7_vulns import product_from

        for f in sweep_found.values():
            product = product_from(f.get("vid"))
            named = len(f.get("hosts") or [])
            for cve_id in f.get("cves") or []:
                if f.get("title"):
                    titles.setdefault(str(cve_id).upper(), []).append((product, f["title"]))
                for host in f.get("hosts") or []:
                    pairs.setdefault((_short(host), str(cve_id).upper()), set()).add(product)
                    own.setdefault((_short(host), str(cve_id).upper()), set()).add(product)
                # brief_facts' "floor" is the check's true in-region count.
                if (f.get("floor") or 0) > named:
                    capped.setdefault(str(cve_id).upper(), []).append(
                        (product, named, f["floor"]))

    reports = ScannerReports(pairs, min(times), capped, titles, feeds) if pairs else None
    if reports is None:
        log.info("no Rapid7 reports recent enough (%sh) to settle unknown versions", MAX_AGE_HOURS)
    _memo.clear()
    _memo[key] = (time.time(), reports)
    return reports


# The sweep read, kept until one of its files changes. load()'s
# memo is keyed on the sweep's own time, so it had to read the sweep to look
# itself up: every CVE lookup re-read both sweep files, 3.8M host names and
# about 12 s on the laptop, before the memo could answer.
_sweep_memo: dict[str, tuple] = {}


def _sweep_stamp(cache, uk_scope) -> tuple:
    import os

    out = []
    for key in (uk_scope.OUT_OF_REGION_KEY, "rapid7_aged_eu", "rapid7_fresh_eu"):
        try:
            out.append(os.path.getmtime(cache._path(key)))
        except (OSError, AttributeError):
            out.append(None)
    return tuple(out)


def _sweep() -> tuple[dict, str | None]:
    """The console sweeps' findings, or nothing if the VM half is not here."""
    try:
        from app.core import brief_facts as bf

        cache, uk_scope = bf._vm()
        stamp = _sweep_stamp(cache, uk_scope)
        hit = _sweep_memo.get("sweep")
        if hit and hit[0] == stamp and None not in stamp:
            return hit[1]
        found = bf._sweep_findings(cache, uk_scope)
        _sweep_memo["sweep"] = (stamp, found)
        return found
    except Exception:  # noqa: BLE001  (no VM caches: the per-host verdicts still count)
        log.warning("console sweep findings unavailable; using stored verdicts only")
        return {}, None


def _parse(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc).replace(tzinfo=None) if parsed.tzinfo else parsed
