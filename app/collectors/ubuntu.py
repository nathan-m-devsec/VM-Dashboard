"""Ubuntu Security Notices and Debian package versions.

Package versions do not always identify their Ubuntu release. A fix is
placed by the HOST's OS release instead, which the console reports as
"Ubuntu Linux 22.04", and the range carries `platform: "ubuntu:22.04"`. See
confidence._platform_ok, which is the other half of this.

The USN JSON carries its own codename-to-version map, so nothing here has to
hardcode that jammy means 22.04 - a hardcoded table would silently miss the
next release.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from app.collectors.base import Collector, RawItem, parse_dt
from app.config import settings

log = logging.getLogger("exposurewall.collect")

NOTICES = "https://ubuntu.com/security/notices.json"

# The API caps `limit` at 20 - anything higher is a 422, not a truncated page,
# so this is a hard ceiling rather than a throughput choice. MAX_PAGES bounds a
# run at 600 notices, comfortably more than a 30-day window holds.
PAGE_SIZE = 20
MAX_PAGES = 30

# Storage bound, matching the RPM feeds.
MAX_RANGES = 240


class UbuntuCollector(Collector):
    name = "Ubuntu Security Notices"
    lane = "vendor_advisory"
    kind = "api"
    url = NOTICES

    def fetch(self) -> list[RawItem]:
        cutoff = datetime.now(timezone.utc) - timedelta(
            days=max(settings.collect_window_days, 1))

        items: list[RawItem] = []
        for page in range(MAX_PAGES):
            payload = self.get(NOTICES, params={
                "limit": PAGE_SIZE, "offset": page * PAGE_SIZE, "order": "newest",
            })
            notices = (payload or {}).get("notices") or []
            if not notices:
                break

            oldest_kept = True
            for notice in notices:
                published = parse_dt(notice.get("published"))
                if published is not None and published.replace(
                        tzinfo=timezone.utc) < cutoff:
                    oldest_kept = False
                    continue
                item = self._item(notice, published)
                if item is not None:
                    items.append(item)
            if not oldest_kept:
                # Newest-first, so once a page runs past the window every later
                # page is older still.
                break

        log.info("USN: %d notice(s) inside the %dd window",
                 len(items), settings.collect_window_days)
        return items

    # ---------------------------------------------------------------- parsing

    @classmethod
    def _item(cls, notice: dict, published) -> RawItem | None:
        usn = notice.get("id")
        cves = [c.upper() for c in (notice.get("cves_ids") or []) if c]
        if not usn or not cves:
            # A USN with no CVE cannot be reconciled against anything.
            return None

        ranges = cls._ranges(notice)
        if not ranges:
            return None

        return RawItem(
            external_id=usn,
            title=f"{usn} - {notice.get('title') or 'Ubuntu security update'}",
            summary=(
                f"Ubuntu published {usn} covering {len(cves)} CVE(s) across "
                f"{len(ranges)} package build(s). Arrived from the Ubuntu "
                "Security Notices API, not from a news feed."
            ),
            url=f"https://ubuntu.com/security/notices/{usn}",
            published_at=published,
            cve_id=cves[0],
            extra={
                "vendor": "Ubuntu",
                "product": ranges[0]["product"],
                "advisory_id": usn,
                "cves": cves,
                "affected_ranges": ranges,
                # Same branch of the CVE upsert as the RPM feeds: one advisory,
                # many CVEs, ranges carrying the packages.
                "origin": "ubuntu",
            },
        )

    @staticmethod
    def _releases(notice: dict) -> dict[str, str]:
        """codename -> release number, from the notice's own map.

        Hardcoding "jammy is 22.04" would quietly miss the next release; the
        API already says it.
        """
        out: dict[str, str] = {}
        for release in notice.get("releases") or []:
            codename, version = release.get("codename"), release.get("version")
            if codename and version:
                out[codename] = str(version)
        return out

    @classmethod
    def _ranges(cls, notice: dict) -> list[dict]:
        """One range per package per release, placed by the OS release."""
        releases = cls._releases(notice)
        out: dict[tuple, dict] = {}
        for codename, packages in (notice.get("release_packages") or {}).items():
            version_number = releases.get(codename)
            if not version_number:
                # Without a release number the host cannot be placed, and an
                # unplaced Debian fix compares against the wrong distribution.
                continue
            for package in packages or []:
                name, fixed = package.get("name"), package.get("version")
                if not name or not fixed:
                    continue
                key = (name, version_number, fixed)
                if key in out:
                    continue
                out[key] = {
                    "vendor": "Ubuntu", "product": name,
                    "platform": f"ubuntu:{version_number}",
                    "version": None, "update_qualified": False,
                    "base_version": None, "update_level": None,
                    "start_including": None, "start_excluding": None,
                    "end_including": None,
                    # The build carrying the fix.
                    "end_excluding": fixed,
                }
        return list(out.values())[:MAX_RANGES]
