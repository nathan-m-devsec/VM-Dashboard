"""Remembering what an ALAS advisory page said.

Amazon publishes no machine-readable index, so the package builds that carry a
fix have to be read from each advisory's HTML page - one request per advisory.
That is 96 requests on every nightly run and ~6,400 for a full backfill, all of
them re-reading pages that have not changed.

A published advisory is effectively immutable, so the parsed builds are kept on
disk and only re-fetched when the feed says the advisory was republished. The
RSS carries a publication date per item, which is what makes that check free -
a cache that had to fetch the page to find out whether the page had changed
would save nothing.

Deliberately stores the PARSED builds rather than the raw HTML: a few hundred
bytes an advisory instead of ~9.5 KB, and the whole cache stays small enough to
load in one read. The trade is that improving the page parser needs the cache
invalidated, which is what SCHEMA is for.
"""
from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path

from app.config import settings

log = logging.getLogger("exposurewall.collect")

CACHE_PATH = settings.data_path / "cache" / "alas_builds.json"

# Bump to discard every entry - the stored value is the OUTPUT of the page
# parser, so a parser that learns to read something new must not keep serving
# what the old one missed.
SCHEMA = 1


class AlasCache:
    """advisory id -> the package builds its page listed."""

    def __init__(self, path: Path | None = None):
        self.path = path or CACHE_PATH
        self._entries: dict[str, dict] = {}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if raw.get("schema") != SCHEMA:
            log.info("ALAS cache schema changed, starting empty")
            return
        entries = raw.get("entries")
        if isinstance(entries, dict):
            self._entries = entries

    def get(self, advisory_id: str, published: str) -> list[str] | None:
        """The builds we already read, or None to fetch the page.

        `published` comes from the RSS item. A republished advisory gets a new
        date and so misses the cache, which is the only signal available that a
        page's content has moved.
        """
        entry = self._entries.get(advisory_id)
        if not entry or entry.get("published") != published:
            return None
        builds = entry.get("builds")
        return list(builds) if isinstance(builds, list) else None

    def put(self, advisory_id: str, published: str, builds: list[str]) -> None:
        self._entries[advisory_id] = {"published": published,
                                      "builds": list(builds)}
        self._dirty = True

    def save(self) -> None:
        """Write atomically - a half-written cache would poison every later run."""
        if not self._dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema": SCHEMA, "entries": self._entries}
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=self.path.parent,
                prefix=self.path.name, suffix=".tmp", delete=False,
            ) as handle:
                json.dump(payload, handle)
                temp = Path(handle.name)
            temp.replace(self.path)
            self._dirty = False
        except OSError as exc:
            # A cache that cannot be written is a performance problem, never a
            # correctness one: the next run simply fetches the pages again.
            log.warning("could not write the ALAS cache: %s", str(exc)[:160])

    def __len__(self) -> int:
        return len(self._entries)
