"""VulnCheck KEV - exploited-in-the-wild, sourced more widely than CISA's.

CISA's catalogue is the one everyone quotes, and it is deliberately
conservative: an entry means the US government has confirmed exploitation
against a federal-relevant product. VulnCheck tracks the same question across
a wider evidence base - vendor advisories, botnet telemetry, ransomware
reporting, public exploit activity - and carries several times as many CVEs,
usually earlier.

This board already treats "on KEV" as a first-class fact: it is one of only
three routes to ACTIONED, and `GateContext.on_kev` short-circuits severity
entirely. Widening what counts as KEV therefore widens the action queue, which
is the point - but it also means the two sources must stay TELLABLE APART. A
CVE that CISA has confirmed and one that VulnCheck alone reports are different
claims, and an analyst pushing back on a ticket deserves to know which they
are looking at.

So entries are stored with their own source recorded, and the intake item says
which catalogue raised it. Nothing here overwrites a CISA entry.

NO KEY, NO FEED - AND THAT IS NOT AN ERROR. VulnCheck's free tier needs a
token: EW_VULNCHECK_API_KEY in .env, or - preferred, and how the OpenAI key is
held - Windows Credential Manager via vm/set_vulncheck_key.py (service
"vulncheck", key "api_key"). Without one the collector reports itself disabled
and the run continues;
a feed nobody configured must not show up on the Freshness page as a feed that
broke, because that is how a real breakage gets ignored.
"""
from __future__ import annotations

import logging
import sys
from datetime import date, datetime, timedelta

from app.collectors.base import Collector, CollectorError, RawItem
from app.config import settings

log = logging.getLogger("exposurewall.collect")

API = "https://api.vulncheck.com/v3/index/vulncheck-kev"
PAGE_SIZE = 500

# The catalogue is large. Pages are pulled until the window is covered or this
# many have been read - a guard against a paging bug turning into an unbounded
# loop against someone else's API.
MAX_PAGES = 40


def _stored_key() -> str:
    """The key from the credential store (vm/secrets_store: a Docker secret in a
    container, the OS keyring on a laptop). Empty when there is none or the
    store cannot be read - absence is not failure, see the module docstring."""
    try:
        from app.vm_mount import VM_DIR

        if str(VM_DIR) not in sys.path:
            sys.path.append(str(VM_DIR))
        import secrets_store  # noqa: E402

        return (secrets_store.get("vulncheck", "api_key") or "").strip()
    except Exception:
        return ""


class VulnCheckKevCollector(Collector):
    name = "VulnCheck KEV"
    lane = "kev_epss"
    kind = "api"
    url = API
    auth_kind = "api_key"

    def __init__(self, api_key: str | None = None) -> None:
        # An explicit argument wins, "" included (tests use it to mean "none").
        self.api_key = (api_key if api_key is not None
                        else settings.vulncheck_api_key or _stored_key()).strip()
        self.entries: list[dict] = []
        self.stats: dict[str, int] = {"read": 0, "stored": 0, "items": 0}

    @property
    def enabled(self) -> bool:  # type: ignore[override]
        """Configured or not. See the module docstring: absence is not failure."""
        return bool(self.api_key)

    def fetch(self) -> list[RawItem]:
        self.entries = []
        if not self.enabled:
            log.info("VulnCheck KEV: no API key (vm/set_vulncheck_key.py or "
                     "EW_VULNCHECK_API_KEY), skipping")
            return []

        cutoff = date.today() - timedelta(days=max(settings.collect_window_days, 1) * 4)
        items: list[RawItem] = []
        cursor = 1

        while cursor <= MAX_PAGES:
            payload = self.get(
                API,
                params={"limit": PAGE_SIZE, "page": cursor},
                headers={"Authorization": f"Bearer {self.api_key}",
                         "Accept": "application/json"},
            )
            rows = payload.get("data") or []
            if not rows:
                break
            self.stats["read"] += len(rows)

            for row in rows:
                for entry in self._entries(row):
                    self.entries.append(entry)
                    self.stats["stored"] += 1
                    added = entry["date_added"]
                    if added and added >= cutoff:
                        items.append(self._item(entry, row))

            meta = payload.get("_meta") or {}
            total_pages = meta.get("total_pages") or meta.get("totalPages")
            if total_pages and cursor >= int(total_pages):
                break
            if len(rows) < PAGE_SIZE:
                break
            cursor += 1

        self.stats["items"] = len(items)
        log.info(
            "VulnCheck KEV: read %(read)s row(s), stored %(stored)s, %(items)s recent item(s)",
            {k: f"{v:,}" for k, v in self.stats.items()},
        )
        return items

    # ---------------------------------------------------------------- shaping

    def _entries(self, row: dict) -> list[dict]:
        """One stored entry per CVE on the row.

        VulnCheck groups by advisory, so a single row can name several CVEs;
        CISA's catalogue is one row per CVE. Flattened here so both sources
        land in the same shape.
        """
        out = []
        for cve_id in row.get("cve") or []:
            if not cve_id:
                continue
            out.append({
                "cve_id": cve_id,
                "vendor": row.get("vendorProject"),
                "product": row.get("product"),
                "name": row.get("shortDescription") or row.get("name"),
                "date_added": _d(row.get("date_added") or row.get("dateAdded")),
                "due_date": _d(row.get("dueDate")),
                "known_ransomware": bool(row.get("knownRansomwareCampaignUse")
                                         in (True, "Known", "known", "true", "True")),
            })
        return out

    def _item(self, entry: dict, row: dict) -> RawItem:
        vendor, product = entry["vendor"], entry["product"]
        label = " ".join(x for x in (vendor, product) if x).strip()
        reported = ", ".join(_reported_by(row)[:3])
        return RawItem(
            external_id=f"vulncheck:{entry['cve_id']}",
            title=f"{label}: {entry['name'] or entry['cve_id']}"[:280],
            label=label or None,
            summary=(
                "VulnCheck reports this CVE as exploited in the wild"
                + (f", sourced from {reported}" if reported else "")
                + ". Not necessarily on the CISA KEV catalogue."
            ),
            url=row.get("vulncheck_xdb_url") or "https://vulncheck.com/kev",
            published_at=(datetime.combine(entry["date_added"], datetime.min.time())
                          if entry["date_added"] else None),
            cve_id=entry["cve_id"],
            extra={
                "vendor": vendor,
                "product": product,
                "kev": True,
                # Which catalogue said so. CISA-confirmed and VulnCheck-only are
                # different claims and must not read identically on the board.
                "kev_source": "vulncheck",
                "origin": "vulncheck",
            },
        )


def _reported_by(row: dict) -> list[str]:
    out: list[str] = []
    for source in row.get("vulncheck_reported_exploitation") or []:
        url = (source or {}).get("url") or ""
        if url:
            host = url.split("//")[-1].split("/")[0]
            if host and host not in out:
                out.append(host)
    return out


def _d(value) -> date | None:
    if not value:
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError:
        return None
