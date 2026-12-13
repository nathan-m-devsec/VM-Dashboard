"""Re-read the CPE update level for CVEs already stored.

`affected_ranges` is written at ingest, so folding the CPE update field into the
version only helps CVEs collected after that change. Oracle Java CVEs already on
the board still carry a bare "1.8.0" and would keep resolving to
CONFIRMED_ABSENT against an installed 1.8.0.431 until they are re-read.

Queries NVD by CPE rather than one CVE at a time - 1,327 stored Oracle CVEs is
1,327 requests the other way, and NVD returns them in pages of 2,000.

Advisory-safe: only `affected_ranges` and `fixed_versions` are rewritten, and
only for CVEs already on the board. It adds no findings and drops none.
"""
from __future__ import annotations

import logging
import time

import httpx
import truststore
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.nvd import EstateIndex, NvdCollector
from app.config import settings
from app.db import init_db, session_scope
from app.models import Asset, Cve

truststore.inject_into_ssl()

log = logging.getLogger("exposurewall.backfill")

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000

# Products whose CPEs pin the build in the update field. Oracle is the reason
# this exists; the list is explicit so the backfill stays a known quantity
# rather than re-reading the whole corpus.
TARGETS = [
    "cpe:2.3:a:oracle:jre",
    "cpe:2.3:a:oracle:jdk",
    "cpe:2.3:a:oracle:java_se",
    "cpe:2.3:a:oracle:graalvm",
    "cpe:2.3:a:adobe:coldfusion",
    # Adobe splits one advisory across the classic and continuous tracks under
    # four product names; stored CVEs kept only one of them until re-read.
    "cpe:2.3:a:adobe:acrobat",
    "cpe:2.3:a:adobe:acrobat_reader",
    "cpe:2.3:a:adobe:acrobat_dc",
    "cpe:2.3:a:adobe:acrobat_reader_dc",
    # One advisory across many products of the same vendor. Microsoft names
    # every affected Windows SKU on a single CVE - CVE-2026-66799 carries 24
    # cpeMatch entries over 13 SKUs - and stored CVEs kept only the one bucket
    # they were filed under, so a Windows Server 2022 host was invisible to an
    # advisory filed under windows 10 1607. Vendor-level rather than per-SKU:
    # there are a dozen Windows SKUs and enumerating them would leave the next
    # one to be missed silently.
    "cpe:2.3:o:microsoft",   # Windows, all SKUs
    "cpe:2.3:a:microsoft",   # Office, SQL Server, Visual Studio, .NET
]


def _pace() -> None:
    time.sleep(0.8 if settings.nvd_api_key else 6.5)


def fetch_for(match_string: str) -> dict[str, dict]:
    """cve_id -> raw NVD cve object, for everything matching this CPE prefix."""
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    out: dict[str, dict] = {}
    offset = 0
    with httpx.Client(timeout=120) as client:
        while True:
            response = client.get(BASE, headers=headers, params={
                "virtualMatchString": match_string,
                "resultsPerPage": PAGE,
                "startIndex": offset,
            })
            if response.status_code != 200:
                log.warning("%s -> HTTP %s", match_string, response.status_code)
                return out
            body = response.json()
            for entry in body.get("vulnerabilities", []) or []:
                cve = entry.get("cve") or {}
                if cve.get("id"):
                    out[cve["id"]] = cve
            total = body.get("totalResults", 0)
            offset += PAGE
            log.info("%s: %s/%s", match_string, min(offset, total), total)
            if offset >= total:
                return out
            _pace()


def run(session: Session) -> dict:
    # Same estate index the live collector uses: _affected only keeps products
    # the estate actually runs, and an empty index would discard everything.
    estate = EstateIndex.from_pairs(
        session.execute(select(Asset.vendor, Asset.product).distinct()).all()
    )
    collector = NvdCollector(estate=estate)
    known = {c.cve_id: c for c in session.execute(select(Cve)).scalars()}

    seen: dict[str, dict] = {}
    for target in TARGETS:
        seen.update(fetch_for(target))
        _pace()

    updated = 0
    gained_update_level = 0
    gained_target_sw = 0
    for cve_id, raw in seen.items():
        row = known.get(cve_id)
        if row is None:
            continue  # never add a CVE the board did not already track
        _vendor, _product, ranges, fixed, relevance = collector._affected(
            raw.get("configurations", []) or [])
        if not relevance or (not ranges and not fixed):
            continue
        if ranges == row.affected_ranges and fixed == row.fixed_versions:
            continue
        if any(r.get("update_level") is not None for r in (ranges or [])):
            gained_update_level += 1
        if any(r.get("target_sw") for r in (ranges or [])):
            gained_target_sw += 1
        row.affected_ranges = ranges
        row.fixed_versions = fixed
        updated += 1

    session.commit()
    return {
        "cves_returned_by_nvd": len(seen),
        "already_on_the_board": sum(1 for c in seen if c in known),
        "rewritten": updated,
        "now_carry_an_update_level": gained_update_level,
        "now_carry_a_target_sw": gained_target_sw,
    }


if __name__ == "__main__":  # python -m app.jobs.backfill_cpe_update
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        for key, value in run(s).items():
            print(f"  {key:28}: {value:,}")
