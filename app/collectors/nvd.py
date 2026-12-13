"""NVD CVE API 2.0 - bulk window ingest, matched locally against the estate.

WHY THIS IS NOT A QUERY-PER-PRODUCT COLLECTOR
---------------------------------------------
The obvious design asks NVD "any CVEs for product X?" once per product. The
estate has 8,810 distinct (vendor, product) pairs, so that is 8,810 requests -
88 minutes with an API key, 14.7 hours without. Cutting the list to the top 90
products makes it fast and *guarantees* misses, which is the failure this board
exists to prevent.

So the question is inverted. NVD publishes ~1,563 modified CVEs a day, and the
API returns 2,000 per page: one request covers a day, four cover a week. We
take all of them and decide locally whether each touches us. Recall becomes
total by construction, and precision becomes ours to explain - which is what
the evidence drawer already does.

WHAT IS KEPT
------------
Storing every CVE would mean ~570k rows a year, almost all irrelevant, and
routing them into Intake would drown the panel that exists to show the handful
of NEWS items a gate rejected. So relevance decides retention:

  product match  - a vendor AND product we run  -> kept, becomes a finding
  vendor match   - a vendor we run, product not recognised -> kept, flagged
  no match       - counted, not stored

The middle case matters more than it looks. "Apache / Log4j Core" in the estate
versus "apache / log4j" in a CPE is a NAMING failure, and a naming failure is
indistinguishable from "no CVEs exist" unless it is recorded. Keeping vendor
matches makes that gap visible instead of silent.
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from app.collectors.base import Collector, CollectorError, RawItem, parse_dt
from app.config import settings
from app.core.matching import (cpe_target_sw, display_name, mobile_only, product_key,
                               python_msi_version, scoped_and_versionless,
                               products_match, split_cpe, vendor_key)

log = logging.getLogger("exposurewall.collect")

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD names a few products in a way no inventory does. vmware:tools is "VMware
# Tools" on 386 hosts here, and "tools" matched none of them: CVE-2025-41244
# (KEV) was filed under Aria Operations and reached 3 open-vm-tools hosts while
# about 21 VMware Tools installs sat below Broadcom's fix. Not git-scm:git onto Git for Windows: whether CVE-2025-48384
# reaches Windows at all is disputed, and that is not a guess to make for
# 135 hosts.
CPE_RENAMES = {("vmware", "tools"): ("vmware", "vmware tools")}

# Oracle has filed Java SE under three CPE names: jre/jdk with the update in
# the update field ("1.8.0:update491"), openjdk in 2021 ("8:update301") and
# java_se in 2022 ("8u321"). The estate lists Java as "JRE", so only the
# first ever matched: 13 CVEs from the 2021-22 CPUs were stored as GraalVM
# alone, and no JRE host was compared.
JAVA_SE_CPES = {("oracle", "java se"), ("oracle", "openjdk")}   # as split_cpe spells them
_JAVA_LEGACY = re.compile(r"^(?:1\.)?([5-8])(?:\.0(?:\.0)?)?(?:u(\d+))?$", re.IGNORECASE)
PAGE = 2000                   # NVD's maximum
MAX_WINDOW_DAYS = 120          # NVD rejects ranges wider than 120 days

# Storage cap on affected_ranges. Was 60, when only one product bucket was
# kept. A Microsoft advisory legitimately spans a dozen Windows SKUs at two
# entries each, so the old cap would now be the thing silently dropping an
# estate product - which is the bug this whole change exists to fix.
MAX_RANGES = 240

# A CPE product string shorter than this is too generic to match on containment
# - "office" would otherwise match "LibreOffice", "core" would match half the
# estate. Below this length the names must be equal.
MIN_CONTAINMENT_LEN = 5

# A containment match must also be proportionate: "log4j" (5) inside
# "log4jcore" (9) is the same product; "windowsapp" (10) inside
# "windowsserver2019standardedition" (32) is not.
MIN_CONTAINMENT_RATIO = 0.5


@dataclass
class EstateIndex:
    """What we run, reduced to comparable keys.

    Built from the live `asset` table, so the collection target set follows the
    inventory automatically. Nothing here is hand-written.
    """

    vendors: set[str] = field(default_factory=set)
    products: dict[str, set[str]] = field(default_factory=dict)   # vendor_key -> product_keys

    @classmethod
    def from_pairs(cls, pairs) -> "EstateIndex":
        index = cls()
        for vendor, product in pairs:
            if python_msi_version(vendor, product):
                vendor, product = "Python", "Python"    # as the resolver reads it
            vk = vendor_key(vendor)
            if not vk:
                continue
            index.vendors.add(vk)
            index.products.setdefault(vk, set()).add(product_key(product))
        return index

    def match(self, vendor: str, product: str) -> str | None:
        """'product', 'vendor', or None."""
        vk = vendor_key(vendor)
        if not vk or vk not in self.vendors:
            return None

        pk = product_key(product)
        known = self.products.get(vk, set())
        if pk in known:
            return "product"

        # Containment, guarded twice: "log4j" should find "Log4j Core", but a
        # short token must not sweep in everything containing it, and neither
        # should a token that is a tiny fraction of what it matches -
        # "windowsapp" inside "windowsserver2019standardedition" is noise.
        if any(products_match(product, candidate) for candidate in known):
            return "product"

        return "vendor"

    def __len__(self) -> int:
        return sum(len(v) for v in self.products.values())


_CPE_UPDATE = re.compile(r"^(?:update|u)(\d+)$", re.IGNORECASE)


def cpe_update_level(criteria: str) -> int | None:
    """The numeric update level in a CPE, or None if it names no update.

    "-" means the base release with no update applied, which is update 0 - it
    is a real point on the line, not an absence.
    """
    parts = criteria.split(":")
    if len(parts) < 7:
        return None
    field = parts[6].strip()
    if field == "-":
        return 0
    match = _CPE_UPDATE.fullmatch(field)
    return int(match.group(1)) if match else None


def version_with_update(criteria: str, version: str | None) -> tuple[str | None, bool]:
    """Fold the CPE `update` component into the version.

    Oracle pins the Java update level in the CPE update field, not the version:
    cpe:2.3:a:oracle:jre:1.8.0:update491. Reading only the version left every
    Java build in the estate comparing as a bare "1.8.0", so an installed
    1.8.0.431 never equalled anything and Java CVEs resolved to CONFIRMED_ABSENT
    across the board.

    Returns (version, update_qualified). The flag matters downstream: a vendor
    that names the affected build in the update field is naming the LAST
    affected release, not enumerating the whole affected set.
    """
    if not version:
        return version, False
    parts = criteria.split(":")
    if len(parts) < 7:
        return version, False
    match = _CPE_UPDATE.fullmatch(parts[6].strip())
    if not match:
        return version, False
    return f"{version}.{match.group(1)}", True


def java_se_entry(base_ver: str | None, update_level: int | None):
    """An openjdk/java_se CPE version on the jre scheme (JAVA_SE_CPES).

    Returns (version, base_version, update_level, update_qualified): "8u321"
    and "8" + update301 become 1.8.0.321 and 1.8.0.301, the last affected
    builds, as "1.8.0:update491" does. 11 and later are already written the
    way the inventory writes them."""
    match = _JAVA_LEGACY.fullmatch((base_ver or "").strip())
    if not match:
        return base_ver, base_ver, None, False
    base = f"1.{match.group(1)}.0"
    update = int(match.group(2)) if match.group(2) else update_level
    if update is None:
        return base, base, None, False
    return f"{base}.{update}", base, update, True


class NvdCollector(Collector):
    name = "NVD CVE API"
    lane = "vendor_advisory"
    kind = "api"
    url = API
    auth_kind = "api_key_optional"
    # What a CPE the estate index does not recognise counts as: nothing, so a
    # record naming nothing the estate runs is not collected. The by-id
    # collectors below set "listed" (NvdKevRecords).
    UNMATCHED: str | None = None
    # A 2,000-record page from NVD can take longer than the 30 s every other
    # feed gets: when one page times out three times, the whole pull - about 23 pages - is thrown away (Collector.get).
    timeout = 90.0
    retries = 5
    max_wait = 60.0

    def __init__(self, estate: EstateIndex | None = None, window_days: int | None = None,
                 published_between: tuple[datetime, datetime] | None = None):
        self.estate = estate or EstateIndex()
        # Set only by the historical backfill; the daily run leaves it None.
        self.published_between = published_between
        self.window_days = min(
            window_days or max(settings.nvd_window_days, 1), MAX_WINDOW_DAYS
        )
        # Reported by the collect job so the wall can say what was evaluated.
        self.stats = {"evaluated": 0, "product_match": 0, "vendor_match": 0, "listed_match": 0,
                      "no_match": 0}
        # Set when NVD stopped answering part-way: what was read is kept and
        # the feed reads "partial" on the health view (collect.run).
        self.partial: str | None = None

    def _pace(self) -> None:
        time.sleep(0.8 if settings.nvd_api_key else 6.5)

    def fetch(self) -> list[RawItem]:
        end = datetime.now(timezone.utc).replace(tzinfo=None)
        start = end - timedelta(days=self.window_days)
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}

        # A historical sweep asks by PUBLICATION date. The daily run asks by
        # last-modified, which is right for catching re-enrichment but useless
        # for walking backwards: NVD re-touches its whole corpus, so old CVEs
        # cluster into recent lastMod windows and a 2019 CVE never appears in
        # a 2019 range.
        if self.published_between:
            start, end = self.published_between
            date_keys = ("pubStartDate", "pubEndDate")
        else:
            date_keys = ("lastModStartDate", "lastModEndDate")

        items: list[RawItem] = []
        offset, total = 0, None

        while True:
            try:
                payload = self.get(
                    API,
                    params={
                        date_keys[0]: start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                        date_keys[1]: end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                        "resultsPerPage": PAGE,
                        "startIndex": offset,
                    },
                    headers=headers,
                )
            except CollectorError:
                # Nothing read: the feed failed. Some pages read: keep them.
                # The daily pull covers 30 days of changes, so the pages not
                # read today are asked for again tomorrow.
                if not offset:
                    raise
                self.partial = (f"NVD stopped answering after {offset:,} of {total or 0:,} "
                                f"records; those were kept and the rest are asked for next run")
                log.warning("NVD: %s", self.partial)
                break
            if total is None:
                total = payload.get("totalResults", 0)
                log.info(
                    "NVD: %s CVE(s) modified in %sd, matching against %s estate product(s)",
                    f"{total:,}", self.window_days, f"{len(self.estate):,}",
                )

            batch = payload.get("vulnerabilities", [])
            if not batch:
                break

            for entry in batch:
                item = self._to_item(entry.get("cve", {}))
                if item is not None:
                    items.append(item)

            offset += len(batch)
            if offset >= (total or 0):
                break
            self._pace()

        log.info(
            "NVD: evaluated %(evaluated)s, kept %(product_match)s product + "
            "%(vendor_match)s vendor match(es), %(no_match)s did not touch the estate",
            {k: f"{v:,}" for k, v in self.stats.items()},
        )
        return items

    # ---------------------------------------------------------------- parsing

    # Asking by id: one small record, so a slow answer is NVD struggling, not
    # a big page. A run where NVD times out on id after id, each one tried
    # three times, can take 36 minutes instead of the usual 5.
    # So stop after a run of failures, and stop asking once the budget is
    # spent; the batches rotate, so what is not asked now is asked later.
    ID_TIMEOUT = 30.0
    ID_RETRIES = 2
    STOP_AFTER_FAILURES = 3
    TIME_BUDGET = 240.0          # seconds, per collector

    def fetch_ids(self, cve_ids: list[str]) -> list[RawItem]:
        """NVD's record for each of these CVEs, by id. One that fails is
        skipped; all of them failing is the collector failing."""
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        self.timeout, self.retries = self.ID_TIMEOUT, self.ID_RETRIES
        items, asked, failed, in_a_row = [], 0, 0, 0
        began = time.monotonic()
        for i, cve_id in enumerate(cve_ids):
            if in_a_row >= self.STOP_AFTER_FAILURES or time.monotonic() - began > self.TIME_BUDGET:
                why = (f"{in_a_row} failed in a row" if in_a_row >= self.STOP_AFTER_FAILURES
                       else f"the {self.TIME_BUDGET:.0f} s budget was spent")
                self.partial = (f"asked {asked} of {len(cve_ids)} ({why}); "
                                f"the rest are asked for on a later run")
                log.warning("%s: %s", self.name, self.partial)
                break
            if i:
                self._pace()
            asked += 1
            try:
                payload = self.get(API, params={"cveId": cve_id}, headers=headers)
            except CollectorError as exc:
                failed += 1
                in_a_row += 1
                log.warning("NVD %s unavailable: %s", cve_id, exc)
                continue
            in_a_row = 0
            for entry in (payload or {}).get("vulnerabilities", []):
                item = self._to_item(entry.get("cve", {}))
                if item is not None:
                    items.append(item)
        if asked and failed == asked:
            raise CollectorError(f"{self.name}: no record could be read")
        return items


    def _to_item(self, cve: dict) -> RawItem | None:
        cve_id = cve.get("id")
        if not cve_id:
            return None
        self.stats["evaluated"] += 1

        vendor, product, ranges, fixed, relevance = self._affected(
            cve.get("configurations", [])
        )

        if relevance is None and not self.UNMATCHED:
            self.stats["no_match"] += 1
            return None
        # Asked for by id and NVD names no product yet (not analysed): kept
        # with none, and Rapid7's report decides its hosts. CVE-2024-6409
        # (OpenSSH) and CVE-2025-6019 (libblockdev), on KEV and reported by
        # Rapid7, had been fetched and dropped every day.
        relevance = relevance or self.UNMATCHED
        self.stats[f"{relevance}_match"] += 1

        desc = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )
        score, vector = self._cvss(cve.get("metrics", {}))
        label = display_name(vendor, product)

        return RawItem(
            external_id=cve_id,
            title=f"{label}: {desc[:110]}".strip() if label else desc[:140],
            label=label or None,
            summary=desc,
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published_at=parse_dt(cve.get("published")),
            cve_id=cve_id,
            extra={
                "vendor": vendor,
                "product": product,
                "cvss_score": score,
                "cvss_vector": vector,
                "affected_ranges": ranges,
                "fixed_versions": fixed,
                "estate_relevance": relevance,
                "origin": "nvd",
            },
        )

    @staticmethod
    def _cvss(metrics: dict) -> tuple[float | None, str | None]:
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData", {})
                return data.get("baseScore"), data.get("vectorString")
        return None, None

    def _affected(self, configurations: list):
        """Pull affected products, keeping the one that best matches the estate.

        A CVE routinely names a dozen unrelated products. CVE-2020-13935 covers
        Apache Tomcat AND several Oracle products whose fixed version is
        21.1.2 - and Tomcat has no version 21. Pooling fixed versions across
        products therefore compares a 9.0.x Tomcat against an Oracle release
        number and calls 445 hosts vulnerable.

        So versions are bucketed BY PRODUCT and only the matched product's
        bucket is returned. A fixed version must come from the same product it
        will be compared against, or it is not evidence of anything.
        """
        rank = {"product": 3, "vendor": 2, "listed": 1}
        buckets: dict[tuple[str, str], dict] = {}
        best_key: tuple[str, str] | None = None
        best_relevance: str | None = None

        for config in configurations:
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable"):
                        continue
                    criteria = match.get("criteria", "")
                    v, p, base_ver = split_cpe(criteria)
                    if not v:
                        continue
                    v, p = CPE_RENAMES.get((v, p), (v, p))
                    ver, update_qualified = version_with_update(criteria, base_ver)
                    update_level = cpe_update_level(criteria)
                    if (v, p) in JAVA_SE_CPES:
                        p = "jre"
                        ver, base_ver, update_level, update_qualified = java_se_entry(
                            base_ver, update_level if update_qualified else None)
                    target_sw = cpe_target_sw(criteria)
                    relevance = self.estate.match(v, p) or self.UNMATCHED
                    if not relevance:
                        continue

                    key = (v, p)
                    bucket = buckets.setdefault(
                        key, {"ranges": [], "fixed": [], "relevance": relevance})
                    # "product" beats "vendor" if the same pair arrives twice.
                    if rank.get(relevance, 0) > rank.get(bucket["relevance"], 0):
                        bucket["relevance"] = relevance
                    bucket["ranges"].append({
                        "vendor": v, "product": p, "version": ver,
                        "update_qualified": update_qualified,
                        # Kept apart as well as composed: Adobe writes an
                        # installed ColdFusion 2023 update 5 as "2023.0.05"
                        # while the CPE composes to "2023.5". Same build, two
                        # spellings - comparing base and update separately is
                        # the only way they line up.
                        "base_version": base_ver,
                        "update_level": update_level,
                        # CPE field 10 - the platform the software runs ON.
                        # "Microsoft Edge for Android" is not Microsoft Edge.
                        "target_sw": target_sw,
                        "start_including": match.get("versionStartIncluding"),
                        "start_excluding": match.get("versionStartExcluding"),
                        "end_including": match.get("versionEndIncluding"),
                        "end_excluding": match.get("versionEndExcluding"),
                    })
                    # versionEndExcluding is the first FIXED build.
                    # versionEndIncluding is the last AFFECTED one and is
                    # deliberately not treated as a fix.
                    end_ex = match.get("versionEndExcluding")
                    if end_ex and end_ex not in bucket["fixed"]:
                        bucket["fixed"].append(end_ex)

                    if rank.get(relevance, 0) > rank.get(best_relevance, 0):
                        best_key, best_relevance = key, relevance

        # A product NVD names only as it runs on a phone ("365 Copilot" for
        # Android) is not what the estate runs, even when the names match: the
        # first such entry was filing a Windows GDI flaw under 365 Copilot
        # (CVE-2026-50387). At the same relevance, prefer the first product
        # with a range that is not phone-only; NVD's order is kept otherwise.
        if best_key is not None and mobile_only(buckets[best_key]["ranges"]):
            for key, bucket in buckets.items():
                if bucket["relevance"] == best_relevance and not mobile_only(bucket["ranges"]):
                    best_key = key
                    break

        # Nor is a versionless entry for one OS ("Microsoft 365" for macOS,
        # every version) while another product the advisory names carries a
        # fix (matching.scoped_and_versionless). CVE-2026-50387 was re-filed
        # under exactly that. Its Windows SKUs, which hold the fixes,
        # match the estate only at vendor level, so this looks past relevance:
        # the same relevance first, then any.
        if best_key is not None and scoped_and_versionless(buckets[best_key]["ranges"]):
            fixed = [k for k, b in buckets.items()
                     if b["fixed"] and not scoped_and_versionless(b["ranges"])]
            same = [k for k in fixed if buckets[k]["relevance"] == best_relevance]
            if same or fixed:
                best_key = (same or fixed)[0]

        if best_key is None:
            return "", "", [], [], None

        # Merge the sibling buckets of the SAME VENDOR whose product name is a
        # variant of the chosen one. Adobe splits one advisory across
        # acrobat_reader (classic track) and acrobat_reader_dc (continuous),
        # and keeping only the first bucket stored the classic fix alone -
        # so an installed 25.001.20428 was compared against 20.005.30763,
        # came out newer, and read CONFIRMED_ABSENT while the continuous
        # range that actually covered it (< 25.001.20432) had been discarded.
        #
        # Same vendor is the guardrail. Pooling ACROSS vendors is what once
        # compared a 9.0.x Tomcat against an Oracle 21.1.2 release number and
        # called 445 hosts vulnerable; products_match alone would not have
        # stopped that, and the vendor check does.
        chosen = buckets[best_key]
        ranges = list(chosen["ranges"])
        fixed = list(chosen["fixed"])
        merged = {best_key}
        for key, bucket in buckets.items():
            vendor, product = key
            if key == best_key or vendor != best_key[0]:
                continue
            if not products_match(best_key[1], product):
                continue
            merged.add(key)
            ranges.extend(bucket["ranges"])
            for f in bucket["fixed"]:
                if f not in fixed:
                    fixed.append(f)

        # Then keep every OTHER bucket the estate actually runs, ranges only.
        #
        # Microsoft ships one advisory across every affected Windows SKU.
        # CVE-2026-66799 names 24 cpeMatch entries over 13 SKUs; we filed it
        # under windows 10 1607, stored that one, and discarded the rest -
        # including the windows_server_2022 the console was flagging. Across a
        # 25-CVE sample we were keeping 16.4% of what NVD publishes.
        #
        # Two guardrails, because this is the code path that once compared a
        # 9.0.x Tomcat against an Oracle 21.1.2 release number and called 445
        # hosts vulnerable:
        #
        #  1. relevance == "product" only. A "vendor" match means we know the
        #     vendor and nothing else - CVE-2018-15756 lists 40 products under
        #     oracle, most of them things that merely BUNDLE WebLogic (Agile
        #     PLM, Debian), and every one would qualify on vendor alone.
        #  2. Ranges only, never `fixed`. A fixed version is compared directly
        #     against an installed build, so it must come from the product it
        #     is compared against. These ranges carry their own vendor/product
        #     and the resolver only ever compares an asset against the ranges
        #     describing what that asset is running.
        for key, bucket in buckets.items():
            if key in merged or bucket["relevance"] != "product":
                continue
            ranges.extend(bucket["ranges"])

        # Cap for storage, but never let the cap be what drops an estate
        # product: the ones the estate runs are kept first.
        ranges.sort(key=lambda r: buckets.get(
            (r.get("vendor"), r.get("product")), {}).get("relevance") != "product")
        return best_key[0], best_key[1], ranges[:MAX_RANGES], fixed, best_relevance


class NvdKevRecords(NvdCollector):
    """NVD's record for KEV CVEs the board holds from another source.

    The daily NVD pull asks for what NVD MODIFIED lately, so a KEV CVE first
    stored from Red Hat, VulnCheck or a news item - and not touched by NVD
    since - never gets NVD's record: Chrome's Skia CVE-2026-3909 stayed "Red
    Hat Enterprise Linux", dated six months late, its Chrome hosts unseen;
    CVE-2026-99999 kept a news paraphrase. There can be hundreds of such CVEs, so a
    rotating batch of BATCH per collection, about 80 seconds with a key."""

    name = "NVD records for KEV CVEs"
    BATCH = 60
    # Run only when there is something to ask for (collect.build_collectors),
    # so a quiet day leaves it unrun: its age is not a stale feed (health.py).
    ON_DEMAND = True
    # Asked for by id because the CVE already matters here - on KEV, or
    # reported by Rapid7 on our hosts - so NVD's record is kept even where the
    # inventory spells its product otherwise: FREAK (CVE-2015-0204, OpenSSL)
    # and eight other KEV CVEs Rapid7 reports on Linux hosts were fetched every
    # day and dropped, "naming nothing the estate runs".
    UNMATCHED = "listed"

    def __init__(self, estate: EstateIndex | None = None, cve_ids: list[str] | None = None):
        super().__init__(estate=estate)
        self.cve_ids = list(cve_ids or [])

    def fetch(self) -> list[RawItem]:
        return self.fetch_ids(self.cve_ids)


class NvdRecheckRecords(NvdKevRecords):
    """NVD's record again for CVEs Rapid7 reports that our stored record
    names nothing the inventory runs for.

    A record is stored once and re-read only when NVD modifies it, so one
    parsed before a collector fix keeps its old reading: the 2021-22 Java
    CVEs stayed GraalVM-only after Oracle's openjdk/java_se names were
    understood. Often over a hundred such CVEs; a rotating BATCH per collection."""

    name = "NVD records Rapid7 contradicts"
    BATCH = 40


class NvdRapid7Records(NvdKevRecords):
    """NVD's record for CVEs Rapid7 reports on our hosts that the board has
    no record of at all.

    Rapid7's report is what brings a CVE onto the board (resolve.tracked_cves),
    but with no record there is nothing to file it under: there can be
    thousands of such CVEs, most of them older than the daily pull's 30 days. The ones on the
    most hosts first, a rotating BATCH per collection."""

    name = "NVD records for Rapid7-reported CVEs"
    BATCH = 60


class NvdProductHistory(NvdCollector):
    """Every NVD record for a product the estate runs but the board has never
    collected a CVE for.

    The daily pull reads what NVD modified in the last 30 days, so a product
    the estate only starts matching - because its installer's vendor name was
    understood, as Python's and LibreOffice's were - would otherwise gain only
    new CVEs, never the ones already published against what it runs. Asked by
    CPE (virtualMatchString), a page or two per product; collect stops asking
    once any of its CVEs is stored."""

    name = "NVD history for newly matched products"
    ON_DEMAND = True        # see NvdKevRecords

    def __init__(self, estate: EstateIndex | None = None, match_strings: list[str] | None = None):
        super().__init__(estate=estate)
        self.match_strings = list(match_strings or [])

    def fetch(self) -> list[RawItem]:
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        items: list[RawItem] = []
        for n, match_string in enumerate(self.match_strings):
            offset = 0
            while True:
                if n or offset:
                    self._pace()
                payload = self.get(API, params={"virtualMatchString": match_string,
                                                "resultsPerPage": PAGE, "startIndex": offset},
                                   headers=headers) or {}
                batch = payload.get("vulnerabilities", [])
                for entry in batch:
                    item = self._to_item(entry.get("cve", {}))
                    if item is not None:
                        items.append(item)
                offset += len(batch)
                if not batch or offset >= payload.get("totalResults", 0):
                    break
            log.info("NVD history %s: %s record(s)", match_string, f"{offset:,}")
        return items
