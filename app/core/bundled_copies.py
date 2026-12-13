"""Copies of a library other software carries inside it.

A library's CVE is filed under the library: Node2Shell (CVE-2026-111497, on
VulnCheck KEV) under Google's Brotli. Linux distributions publish
fixed builds of their libbrotli packages, and those were all the board could
match: 68 hosts, every one a Linux package. Node.js carries its own copy of
Brotli inside the runtime, so the 87 hosts on a Node.js release the 21 Oct
security release fixes read as nothing. NVD adds a carrier's ranges in time
(zlib's CVE-2016-9840 names Node.js), but a KEV entry cannot wait for that.

config/bundled_copies.json holds the carrier's own fixed releases, per CVE,
each with the carrier's advisory. collect.merge_bundled_copies adds them to the
CVE's ranges on every collect, as a feed's ranges are added. The resolver then
judges the carrier's installs by version, and Rapid7's check on the carrier is
the same claim as ours (reconcile._same_product).
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

from app.config import ROOT

log = logging.getLogger("exposurewall.bundled")

PATH = ROOT / "config" / "bundled_copies.json"
_RANGE_FIELDS = ("vendor", "product", "start_including", "start_excluding",
                 "end_including", "end_excluding")
# NVD's stored shape, so a carrier's range reads as any CPE range does.
_NVD_SHAPE = {"version": None, "update_qualified": False, "base_version": None,
              "update_level": None, "target_sw": None}


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> dict[str, list[dict]]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("bundled copies unreadable (%s): %s", path, exc)
        return {}
    out: dict[str, list[dict]] = {}
    for cve_id, entry in raw.items():
        if cve_id.startswith("_") or not isinstance(entry, dict):
            continue
        ranges = [{**_NVD_SHAPE, **{k: r.get(k) for k in _RANGE_FIELDS}} for r in entry.get("ranges") or []
                  if isinstance(r, dict) and r.get("product")]
        if ranges:
            out[cve_id.strip().upper()] = ranges
    return out


def ranges_by_cve(path: Path | None = None) -> dict[str, list[dict]]:
    """CVE -> the carriers' ranges, in the shape NVD's ranges are stored."""
    path = path or PATH
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    return _load(str(path), mtime)
