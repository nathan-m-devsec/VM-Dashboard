"""FIRST EPSS.

Run daily. APPEND to epss_score, never overwrite - that table is the movers
panel, and a history that gets overwritten cannot show movement. Days
older than 45 are pruned by app/jobs/retention.py.
"""
from __future__ import annotations

import gzip
import logging
import re
from datetime import date

from app.collectors.base import Collector, CollectorError, RawItem

log = logging.getLogger("exposurewall.collect")

API = "https://api.first.org/data/v1/epss"
BATCH = 60  # comma-joined CVE ids per request

# EPSS publishes its whole daily model as one gzipped CSV. Asking the API for
# scores 60 CVEs at a time meant 286 sequential requests per run for the ~17,000
# CVEs on the board - minutes of a nightly job spent re-fetching a file that is
# 2.6 MB and downloads in two seconds.
#
# The API is kept as a fallback, not deleted: a bulk endpoint that moves or
# 404s must degrade to a slower run, never to no EPSS at all. EPSS drives the
# movers panel and part of the score, so losing it silently would be worse than
# a slow collect.
BULK = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

# "#model_version:v2026.06.15,score_date:2026-09-07T12:00:22Z"
SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


class EpssCollector(Collector):
    name = "FIRST EPSS"
    lane = "kev_epss"
    kind = "api"
    url = API
    produces_items = False  # scores, not intake items

    def __init__(self, cve_ids: list[str] | None = None, history_for: list[str] | None = None):
        self.cve_ids = list(dict.fromkeys(cve_ids or []))
        # CVEs to pull 30 days of real history for, so the movers panel has a
        # trend on day one rather than a single point. This is genuine EPSS
        # history from FIRST, not a synthesised series.
        self.history_for = list(dict.fromkeys(history_for or []))
        self.scores: list[dict] = []

    def fetch(self) -> list[RawItem]:
        """Populates self.scores. Returns no intake items by design."""
        self.scores = []

        for i in range(0, len(self.history_for), 20):
            chunk = self.history_for[i : i + 20]
            payload = self.get(
                API, params={"cve": ",".join(chunk), "scope": "time-series"}
            )
            self.scores.extend(self._series(payload))

        if self.cve_ids:
            rows = self._from_bulk(self.cve_ids)
            if rows is None:
                log.warning("EPSS bulk file unavailable, falling back to the API "
                            "(%s request(s))", -(-len(self.cve_ids) // BATCH))
                for i in range(0, len(self.cve_ids), BATCH):
                    chunk = self.cve_ids[i : i + BATCH]
                    payload = self.get(API, params={"cve": ",".join(chunk),
                                                    "limit": len(chunk)})
                    self.scores.extend(self._rows(payload))
            else:
                self.scores.extend(rows)
        elif not self.history_for:
            # No tracked CVEs yet - take the top of the distribution so the
            # table is not empty on a first run.
            payload = self.get(API, params={"limit": 200, "order": "!epss"})
            self.scores.extend(self._rows(payload))
        return []

    def _from_bulk(self, wanted: list[str]) -> list[dict] | None:
        """Today's scores for `wanted`, from the one-file daily model.

        Returns None - not an empty list - when the file cannot be used, so the
        caller can tell "the bulk path is unavailable" from "these CVEs have no
        score today". Answering [] for the first would silently drop EPSS.
        """
        try:
            blob = self.get(BULK, expect="bytes")
            text = gzip.decompress(blob).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 - any failure falls back
            log.warning("EPSS bulk download failed: %s", str(exc)[:160])
            return None

        lines = text.splitlines()
        if len(lines) < 3:
            return None

        header = SCORE_DATE.search(lines[0])
        try:
            as_of = date.fromisoformat(header.group(1)) if header else date.today()
        except ValueError:
            as_of = date.today()

        want = set(wanted)
        out: list[dict] = []
        for line in lines[2:]:              # 0 = model comment, 1 = column names
            cve, _, rest = line.partition(",")
            if cve not in want:
                continue
            score, _, percentile = rest.partition(",")
            try:
                out.append({"cve_id": cve, "as_of_date": as_of,
                            "score": float(score),
                            "percentile": float(percentile or 0.0)})
            except ValueError:
                continue
        log.info("EPSS: %s of %s tracked CVE(s) scored from the daily file",
                 f"{len(out):,}", f"{len(want):,}")
        return out

    @classmethod
    def _series(cls, payload: dict) -> list[dict]:
        """Flatten scope=time-series into one row per (cve, date)."""
        out = []
        for row in payload.get("data", []):
            cve = row.get("cve")
            if not cve:
                continue
            for point in row.get("time-series", []):
                parsed = cls._point(cve, point)
                if parsed:
                    out.append(parsed)
            head = cls._point(cve, row)
            if head:
                out.append(head)
        return out

    @staticmethod
    def _point(cve: str, point: dict) -> dict | None:
        try:
            return {
                "cve_id": cve,
                "as_of_date": date.fromisoformat(point["date"][:10]),
                "score": float(point["epss"]),
                "percentile": float(point.get("percentile", 0.0)),
            }
        except (KeyError, TypeError, ValueError):
            return None

    @staticmethod
    def _rows(payload: dict) -> list[dict]:
        if payload.get("status") not in (None, "OK"):
            raise CollectorError(f"EPSS returned status {payload.get('status')}")
        out = []
        for row in payload.get("data", []):
            cve = row.get("cve")
            if not cve:
                continue
            try:
                as_of = date.fromisoformat(row.get("date") or str(date.today()))
            except ValueError:
                as_of = date.today()
            out.append(
                {
                    "cve_id": cve,
                    "as_of_date": as_of,
                    "score": float(row.get("epss", 0.0)),
                    "percentile": float(row.get("percentile", 0.0)),
                }
            )
        return out
