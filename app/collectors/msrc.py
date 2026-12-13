"""Microsoft Security Response Center, via the public CVRF v3 API.

MSRC provides Microsoft's security updates directly.

TWO THINGS THIS ADDS THAT NVD CANNOT.

1. THE EXPLOITABILITY INDEX. Microsoft states, per CVE, whether it is being
   exploited and whether it was publicly disclosed - Threat entries of Type 1,
   e.g. "Publicly Disclosed:No;Exploited:Yes;...". That is the vendor asserting
   exploitation in its own advisory, frequently before CISA adds it to KEV. In
   the September 2026 document, 2 of 1,187 CVEs carried Exploited:Yes. Finding
   those two is the entire point.

2. TIMING. Same day, from the source.

WHY IT IS FILTERED, AND HOW. A Patch Tuesday document holds ~1,187 CVEs, and
not all of them are even Microsoft products - the same document carries libpcap
on Mariner and Tcpdump. Emitting all of it would bury the board. So a CVE is
kept when EITHER:

  * Microsoft says it is exploited or publicly disclosed - kept regardless of
    whether we run the product, because "exploited right now" is worth knowing
    about even when it lands on nothing here; or
  * its affected products intersect the estate, judged by the SAME EstateIndex
    the NVD collector uses. Two collectors disagreeing about what "we run this"
    means is how a board ends up contradicting itself.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from app.collectors.base import Collector, CollectorError, RawItem, parse_dt
from app.collectors.nvd import EstateIndex
from app.core.matching import display_name

log = logging.getLogger("exposurewall.collect")

UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

# Threat.Type values in the CVRF Microsoft publishes.
THREAT_IMPACT = 0        # "Remote Code Execution", "Elevation of Privilege"
THREAT_EXPLOITABILITY = 1  # the Exploitability Index string
THREAT_SEVERITY = 3      # "Critical", "Important", "Moderate"

# How many monthly documents to read. Two covers the current month plus the
# previous one, so a run early in a month still sees the last Patch Tuesday,
# and an out-of-band release published between them is not missed.
DOCUMENTS = 2


class MsrcCollector(Collector):
    name = "Microsoft MSRC"
    lane = "vendor_advisory"
    kind = "api"
    url = UPDATES
    follow_hosts = ("api.msrc.microsoft.com",)  # CvrfUrl
    auth_kind = "none"

    def __init__(self, estate: EstateIndex | None = None, documents: int = DOCUMENTS):
        self.estate = estate or EstateIndex()
        self.documents = documents
        self.stats: dict[str, int] = {"evaluated": 0, "exploited": 0,
                                      "estate_match": 0, "skipped": 0}

    # ---------------------------------------------------------------- fetch

    def fetch(self) -> list[RawItem]:
        listing = self.get(UPDATES, headers={"Accept": "application/json"})
        docs = listing.get("value") or []
        if not docs:
            raise CollectorError("MSRC returned no update documents")

        docs.sort(key=lambda d: d.get("InitialReleaseDate") or "", reverse=True)
        items: list[RawItem] = []
        for entry in docs[: self.documents]:
            href = entry.get("CvrfUrl")
            if not href:
                continue
            document = self.get(self.followed(href), headers={"Accept": "application/json"})
            items.extend(self._from_document(document, entry.get("ID") or ""))

        log.info(
            "MSRC: evaluated %(evaluated)s CVE(s), kept %(exploited)s exploited or "
            "disclosed + %(estate_match)s touching the estate, skipped %(skipped)s",
            {k: f"{v:,}" for k, v in self.stats.items()},
        )
        return items

    def _from_document(self, document: dict, doc_id: str) -> list[RawItem]:
        products = _product_names(document.get("ProductTree") or {})
        released = parse_dt(
            (document.get("DocumentTracking") or {})
            .get("CurrentReleaseDate")
        )

        out: list[RawItem] = []
        seen: set[str] = set()
        for vuln in document.get("Vulnerability") or []:
            cve_id = vuln.get("CVE")
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)
            self.stats["evaluated"] += 1

            flags = _exploitability(vuln)
            affected = _affected_products(vuln, products)
            match = self._estate_match(affected)

            if not (flags["exploited"] or flags["publicly_disclosed"] or match):
                self.stats["skipped"] += 1
                continue
            if flags["exploited"] or flags["publicly_disclosed"]:
                self.stats["exploited"] += 1
            else:
                self.stats["estate_match"] += 1

            vendor, product = "Microsoft", match or _first(affected)
            # Fixed builds BUCKETED BY PRODUCT, and only the matched product's
            # bucket is carried. One Patch Tuesday CVE ships different builds
            # per Windows release - 10.0.26100.x for Server 2025, 10.0.26200.x
            # for Windows 11 25H2 - and pooling them would compare a Server
            # 2019 host against a Windows 11 fix. That is the same trap
            # NvdCollector._affected documents, in a different feed.
            fixed = _fixed_builds(vuln, products).get(product, []) if product else []
            # SQL Server is filed as the inventory names it, with a range per
            # servicing line: a bare fix list cannot tell GDR from CU.
            ranges = _sql_server_ranges(vuln, products)
            if ranges and product and _SQL_SERVER.match(product):
                product = _estate_name(product)
                fixed = sorted({r["end_excluding"] for r in ranges
                                if r["product"] == product.lower()})
            label = display_name(vendor, product)
            title = _title(vuln)
            headline = f"{label}: {title}" if label else title

            out.append(
                RawItem(
                    external_id=cve_id,
                    title=headline[:280],
                    label=label or None,
                    summary=_summary(vuln, flags, affected),
                    url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}",
                    published_at=parse_dt(vuln.get("ReleaseDate")) or released,
                    cve_id=cve_id,
                    extra={
                        "vendor": vendor,
                        "product": product,
                        "severity": _severity(vuln),
                        "cvss_score": _cvss(vuln),
                        "origin": "msrc",
                        "msrc_document": doc_id,
                        # Microsoft's own assertion, carried through so a gate
                        # can rank on the vendor's word rather than on ours.
                        "exploited": flags["exploited"],
                        "publicly_disclosed": flags["publicly_disclosed"],
                        "exploitability": flags["label"],
                        # Only present when Microsoft published a build for
                        # THIS product. Absent is honest; a wrong one is not.
                        "fixed_versions": fixed,
                        "affected_ranges": ranges or None,
                    },
                )
            )
        return out

    def _estate_match(self, affected: list[str]) -> str | None:
        """The first affected product this estate actually runs."""
        for name in affected:
            if self.estate.match("Microsoft", _estate_name(name)) == "product":
                return name
        return None


# ---------------------------------------------------------------- parsing


# SQL Server as MSRC names it - "Microsoft SQL Server 2019 for x64-based Systems
# (GDR)" - against the inventory's "SQL Server 2019". The names never matched,
# so every SQL Server CVE Microsoft did not call exploited was skipped, and the
# board held GitHub's copy instead: no product, no version comparison, a single
# guessed plane.
_SQL_SERVER = re.compile(r"^Microsoft (SQL Server \d{4})\b", re.I)


def _estate_name(name: str) -> str:
    m = _SQL_SERVER.match(name or "")
    return m.group(1) if m else name


def _sql_server_ranges(vuln: dict, names: dict[str, str]) -> list[dict]:
    """The affected builds of each SQL Server release, from Microsoft's fixes.

    A release ships lines of builds - GDR, security fixes only (15.0.2xxx), and
    CU (15.0.4xxx) - each with its own fix, and the line is the build's
    thousands. A bare fix list cannot say which fix a host needs: a patched GDR
    host sits "below" the CU fix. So each fix covers its own line and every
    line under it back to the fix before. Not its own line alone: SQL Server
    2017 RTM (14.0.1000.169) sits under the GDR fix 14.0.2140.2, and 2025 CU
    hosts on 17.0.4065.4 under the fix 17.0.5015.4, with no fix of their own
    line between; read as untouched, Rapid7 reported all seven."""
    lines: dict[str, dict[int, tuple]] = {}
    for name, builds in _fixed_builds(vuln, names).items():
        m = _SQL_SERVER.match(name)
        if not m:
            continue
        for build in builds:
            parts = str(build).split(".")
            if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
                continue
            key = tuple(int(p) for p in parts[:3])
            # One fix per line. Microsoft ships no second, and if it did the
            # higher is the one a host on that line has to reach.
            fixes = lines.setdefault(m.group(1).lower(), {})
            line = key[2] // 1000
            if line not in fixes or key > fixes[line][0]:
                fixes[line] = (key, str(build))
    out: list[dict] = []
    for release, fixes in lines.items():
        start = None
        for line in sorted(fixes):
            key, build = fixes[line]
            out.append({"vendor": "microsoft", "product": release,
                        "start_including": start or f"{key[0]}.{key[1]}.0.0",
                        "end_excluding": build})
            start = f"{key[0]}.{key[1]}.{(line + 1) * 1000}.0"
    return out


def _product_names(tree: dict) -> dict[str, str]:
    """ProductID -> readable name, flattened out of the nested branches."""
    names: dict[str, str] = {}

    def take(node: dict) -> None:
        for entry in node.get("FullProductName") or []:
            pid, value = entry.get("ProductID"), entry.get("Value")
            if pid and value:
                names[pid] = value
        for branch in node.get("Branch") or []:
            take(branch)

    take(tree)
    return names


def _affected_products(vuln: dict, names: dict[str, str]) -> list[str]:
    """Products Microsoft lists as affected, in document order.

    ProductStatuses carries a Type - 3 is "Known Affected". Anything else is a
    status we should not read as exposure.
    """
    out: list[str] = []
    for status in vuln.get("ProductStatuses") or []:
        if status.get("Type") != 3:
            continue
        for pid in status.get("ProductID") or []:
            name = names.get(pid)
            if name and name not in out:
                out.append(name)
    return out


def _fixed_builds(vuln: dict, names: dict[str, str]) -> dict[str, list[str]]:
    """product name -> the fixed builds Microsoft published FOR THAT PRODUCT.

    Type 2 is the security-update remediation; it is the only one carrying a
    FixedBuild. Kept per product because a single CVE ships a different build
    for every Windows release it touches.
    """
    out: dict[str, list[str]] = {}
    for remediation in vuln.get("Remediations") or []:
        build = remediation.get("FixedBuild")
        if not build:
            continue
        for pid in remediation.get("ProductID") or []:
            name = names.get(pid)
            if not name:
                continue
            bucket = out.setdefault(name, [])
            if build not in bucket:
                bucket.append(build)
    return out


def _exploitability(vuln: dict) -> dict:
    """Microsoft's Exploitability Index, parsed.

    The string looks like
      "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:..."
    Parsed by field rather than by substring: "Exploited:No" contains the word
    "Exploited", and reading it as exploitation would raise the whole document.
    """
    raw = ""
    for threat in vuln.get("Threats") or []:
        if threat.get("Type") == THREAT_EXPLOITABILITY:
            raw = (threat.get("Description") or {}).get("Value") or ""
            if raw:
                break

    fields = {}
    for part in raw.split(";"):
        if ":" in part:
            key, _, value = part.partition(":")
            fields[key.strip().lower()] = value.strip().lower()

    return {
        "exploited": fields.get("exploited") == "yes",
        "publicly_disclosed": fields.get("publicly disclosed") == "yes",
        "label": raw or None,
    }


def _title(vuln: dict) -> str:
    title = vuln.get("Title")
    if isinstance(title, dict):
        return (title.get("Value") or "").strip()
    return str(title or "").strip()


def _severity(vuln: dict) -> str | None:
    for threat in vuln.get("Threats") or []:
        if threat.get("Type") == THREAT_SEVERITY:
            value = (threat.get("Description") or {}).get("Value")
            if value:
                return value
    return None


def _impacts(vuln: dict) -> list[str]:
    out: list[str] = []
    for threat in vuln.get("Threats") or []:
        if threat.get("Type") == THREAT_IMPACT:
            value = (threat.get("Description") or {}).get("Value")
            if value and value not in out:
                out.append(value)
    return out


def _cvss(vuln: dict) -> float | None:
    """The highest base score Microsoft published for this CVE.

    A CVE can score differently per product; the worst case is the one an
    analyst should be shown first.
    """
    scores = [
        s.get("BaseScore") for s in (vuln.get("CVSSScoreSets") or [])
        if isinstance(s.get("BaseScore"), (int, float))
    ]
    return max(scores) if scores else None


def _summary(vuln: dict, flags: dict, affected: list[str]) -> str:
    bits: list[str] = []
    if flags["exploited"]:
        # Deliberately in the words the exploitation gates already look for.
        bits.append("Microsoft reports this CVE as actively exploited.")
    if flags["publicly_disclosed"]:
        bits.append("Publicly disclosed before the fix shipped.")
    impacts = _impacts(vuln)
    if impacts:
        bits.append("Impact: " + ", ".join(impacts[:3]) + ".")
    if affected:
        shown = ", ".join(affected[:4])
        more = f" (+{len(affected) - 4} more)" if len(affected) > 4 else ""
        bits.append(f"Affected: {shown}{more}.")
    if flags["label"]:
        bits.append(f"Exploitability index: {flags['label']}")
    return " ".join(bits)


def _first(values: list[str]) -> str | None:
    return values[0] if values else None
