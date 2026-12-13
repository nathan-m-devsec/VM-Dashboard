"""Rapid7's own vulnerability verdicts, pulled for cross-checking.

The console has already adjudicated every host it scans. We do our own matching
from NVD, and the two have never been compared - so a matching bug on our side
has been undetectable. This collector fetches the console's verdicts so the
reconciliation job can say where the two disagree.

It never writes a Finding and never changes a confidence state. It is a second
opinion, held next to ours, not above it.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import datetime, timezone

import httpx

from app.collectors import rapid7

log = logging.getLogger("exposurewall.rapid7.vulns")

SOURCE = "rapid7-console-uk"

# Rapid7 names its checks after what they detect: "google-chrome-cve-2026-84323",
# "msft-cve-2026-1234". 98% of the definitions on this estate carry the CVE in
# the id. The rest are configuration checks - "ssl-static-key-ciphers",
# "cifs-smb-signing-not-required" - which have no CVE because they are not
# vulnerabilities in a product version. Those are correctly skipped: this job
# reconciles CVE verdicts, and a config check has nothing to reconcile against.
CVE_IN_ID = re.compile(r"cve-(\d{4})-(\d{4,7})", re.IGNORECASE)

# An asset can have more than one page of findings.
PAGE_SIZE = 500


def cve_from(vuln_id: str | None) -> str | None:
    """CVE-YYYY-NNNN from a Rapid7 check id, or None for a config check."""
    if not vuln_id:
        return None
    match = CVE_IN_ID.search(vuln_id)
    return f"CVE-{match.group(1)}-{match.group(2)}" if match else None


def product_from(vuln_id: str | None) -> str | None:
    """The product a check is about: "microsoft-edge-cve-2026-78985" -> "microsoft-edge".

    Rapid7 names Chromium CVEs once per browser. Comparing on the CVE alone made
    every Edge finding look like a Chrome miss.
    """
    if not vuln_id:
        return None
    match = CVE_IN_ID.search(vuln_id)
    if not match:
        return None
    prefix = vuln_id[: match.start()].strip("-").strip()
    return prefix[:80] or None


def asset_verdicts(client: httpx.Client, asset_id: int) -> dict[str, tuple[str, str | None]]:
    """cve_id -> status for one console asset.

    Where a host has several checks for the same CVE, "vulnerable" wins: one
    check finding it is enough, and reporting the milder verdict would hide it.
    """
    out: dict[str, tuple[str, str | None]] = {}
    page = 0
    while True:
        response = client.get(
            f"/api/3/assets/{asset_id}/vulnerabilities?size={PAGE_SIZE}&page={page}")
        if response.status_code == 404:
            return out
        response.raise_for_status()
        body = response.json()
        for entry in body.get("resources") or []:
            vuln_id = entry.get("id")
            cve_id = cve_from(vuln_id)
            if not cve_id:
                continue
            status = (entry.get("status") or "").strip().lower()
            if status not in ("vulnerable", "invulnerable"):
                continue
            product = product_from(vuln_id)
            prior = out.get(cve_id)
            if prior is None or prior[0] != "vulnerable":
                out[cve_id] = (status, product)
        page += 1
        if page >= int((body.get("page") or {}).get("totalPages") or 0):
            return out


def sweep(
    assets: dict[int, str],
    client: httpx.Client | None = None,
    progress_every: int = 200,
) -> tuple[dict[tuple[str, str], tuple[str, int, set]], dict]:
    """Fetch verdicts for every console asset id, keyed by (hostname, cve_id).

    `assets` maps console asset id -> hostname. Several asset ids can share a
    hostname (the estate holds a few of those), so their verdicts are merged the
    same way duplicate checks are: vulnerable wins, and the count of contributing
    records is kept so the report can say the merge happened.
    """
    owned = client is None
    client = client or rapid7.build_client()
    merged: dict[tuple[str, str], tuple[str, int, set]] = {}
    stats = {"assets_queried": 0, "assets_failed": 0, "verdicts": 0, "config_checks_skipped": 0}

    try:
        for index, (asset_id, hostname) in enumerate(assets.items(), start=1):
            try:
                verdicts = asset_verdicts(client, asset_id)
            except Exception as exc:  # one unreachable asset must not end the sweep
                stats["assets_failed"] += 1
                log.warning("asset %s vulnerabilities failed: %s", asset_id, str(exc)[:120])
                continue
            stats["assets_queried"] += 1

            for cve_id, (status, product) in verdicts.items():
                key = (hostname, cve_id)
                existing = merged.get(key)
                if existing is None:
                    merged[key] = (status, 1, {product} if product else set())
                else:
                    prior, count, products = existing
                    strongest = "vulnerable" if "vulnerable" in (prior, status) else prior
                    if product:
                        products.add(product)
                    merged[key] = (strongest, count + 1, products)

            if progress_every and index % progress_every == 0:
                log.info("verdicts: %s/%s assets", index, len(assets))

        stats["verdicts"] = len(merged)
        return merged, stats
    finally:
        if owned:
            client.close()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
