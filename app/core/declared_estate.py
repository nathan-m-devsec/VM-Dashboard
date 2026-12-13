"""Declared products that a scanner inventory may miss.

Network equipment without a scanner agent can be absent from the inventory.
Product declarations in config/declared_estate.json complement that inventory:
  - the vendor's RSS feed keeps titles naming it (psirt_rss.RssCollector);
  - the vendor-advisory gate files an advisory naming it, saying it matched
    the DECLARED estate -- never a host count, which nobody has;
  - the AI's software search reports it as declared.

Match words are whole words: "apic" would also match "Apicurio" and
"x2apic", which is why the file spells the controller out in full.

"exclude" words veto a match (WordPress core): "WordPress core"
is the phrase core advisories use, but plugin advisories say it in passing -
"The SiteOrigin CSS plugin for WordPress ... WordPress core's comment URL" -
and the example declares core only. An advisory naming the product AND an exclude
word is not about the declared product.
"""
from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from pathlib import Path

from app.config import ROOT

log = logging.getLogger("exposurewall.declared")

PATH = ROOT / "config" / "declared_estate.json"


def _words(raw) -> list[str]:
    return [w.strip().lower() for w in raw or [] if w and w.strip()]


def _pattern(words: list[str]) -> re.Pattern | None:
    return re.compile("|".join(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])"
                               for w in words)) if words else None


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> tuple[dict, ...]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("declared estate unreadable (%s): %s", path, exc)
        return ()
    out = []
    for p in raw.get("products") or []:
        words = _words(p.get("match"))
        if not (p.get("vendor") and p.get("product") and words):
            continue
        exclude = _words(p.get("exclude"))
        out.append({**p, "match": words, "exclude": exclude,
                    "pattern": _pattern(words), "exclude_pattern": _pattern(exclude)})
    return tuple(out)


def entries(path: Path | None = None) -> tuple[dict, ...]:
    p = Path(path or PATH)
    try:
        mtime = p.stat().st_mtime
    except OSError:
        return ()
    return _load(str(p), mtime)


def label(entry: dict) -> str:
    return f"{entry['vendor']} {entry['product']} ({entry.get('models') or 'declared'})"


def short_name(declared_label: str | None) -> str | None:
    """"WordPress Core (the WordPress core ...)" -> "WordPress Core": the name
    a reason string carries, without the models note in brackets."""
    return declared_label.split(" (", 1)[0].strip() if declared_label else None


def match_text(text: str, path: Path | None = None) -> dict | None:
    """The first declared product an advisory's text names, or None."""
    low = (text or "").lower()
    for e in entries(path):
        if e["pattern"].search(low) and not (e["exclude_pattern"] and e["exclude_pattern"].search(low)):
            return e
    return None


def for_product(vendor: str | None, product: str | None, path: Path | None = None) -> dict | None:
    """The declared entry for a (vendor, product) a collector attached, or None."""
    v, p = (vendor or "").strip().lower(), (product or "").strip().lower()
    for e in entries(path):
        if e["vendor"].lower() == v and e["product"].lower() == p:
            return e
    return None


def rss_rules(vendor: str | None, path: Path | None = None) -> list[dict]:
    """Product rules for a vendor's PSIRT feed: keep titles naming declared kit."""
    v = (vendor or "").strip().lower()
    return [{"match": e["match"], "exclude": e["exclude"], "product": e["product"]}
            for e in entries(path) if e["vendor"].lower() == v]
