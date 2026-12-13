"""CrowdStrike Falcon Intelligence reports, as Intel items.

Reads the reports the CrowdStrike refresh step stored (vm/crowdstrike.py
fetch_intel) rather than calling CrowdStrike itself: every CrowdStrike call
stays in one place, behind one read-only key, and the morning refresh runs that
step before the collect.

TITLES AND LINKS ONLY. The reports are CrowdStrike's
licensed content, so an item carries the report's title, its Falcon link and
our own one-line summary of what it is about -- never the report's text or
description. The title is what the AI may see, like any other headline.
"""
from __future__ import annotations

import sys

from app.collectors.base import Collector, RawItem, parse_dt

ORIGIN = "crowdstrike_intel"


def _stored() -> dict | None:
    try:
        from app.vm_mount import VM_DIR

        if str(VM_DIR) not in sys.path:
            sys.path.append(str(VM_DIR))
        import cache  # noqa: E402
        import crowdstrike  # noqa: E402

        _, data = cache.load(crowdstrike.INTEL_KEY)
        return data or None
    except Exception:
        return None


def _summary(r: dict) -> str:
    """Ours, from the report's tags: who and where, not what it says."""
    bits = []
    if r.get("actors"):
        bits.append("covers " + ", ".join(r["actors"][:4]) + (" and others" if len(r["actors"]) > 4 else ""))
    home = [c for c in r.get("countries") or [] if c in ("United Kingdom", "Ireland")]
    if home:
        bits.append("names " + " and ".join(home) + " as a target")
    near = [i for i in r.get("industries") or [] if i in ("Education", "Healthcare")]
    if near:
        bits.append("targets " + ", ".join(near))
    kind = r.get("type") or "report"
    return (f"CrowdStrike Falcon Intelligence {kind.lower()}"
            + (f": {'; '.join(bits)}" if bits else "")
            + ". Read it in Falcon (sign-in needed); the dashboard keeps the title and link only.")


class CrowdStrikeReportsCollector(Collector):
    name = "CrowdStrike Intel reports"
    lane = "situational"
    kind = "api"
    url = "https://api.eu-1.crowdstrike.com"
    auth_kind = "token"

    def __init__(self, stored: dict | None = None) -> None:
        self._data = stored if stored is not None else _stored()

    @property
    def enabled(self) -> bool:  # type: ignore[override]
        """Off until the CrowdStrike step has stored reports at least once."""
        return bool(self._data)

    def fetch(self) -> list[RawItem]:
        items = []
        for r in (self._data or {}).get("reports") or []:
            if not r.get("id") or not r.get("name"):
                continue
            cves = r.get("cves") or []
            items.append(RawItem(
                external_id=f"cs-report-{r['id']}",
                title=f"CrowdStrike: {r['name']}",
                label="CrowdStrike",
                summary=_summary(r),
                url=r.get("url"),
                published_at=parse_dt(r.get("created")),
                cve_id=cves[0] if cves else None,
                extra={"origin": ORIGIN, "cves": cves, "actors": r.get("actors") or [],
                       "countries": r.get("countries") or [],
                       "industries": r.get("industries") or [], "vendor": None, "product": None},
            ))
        return items
