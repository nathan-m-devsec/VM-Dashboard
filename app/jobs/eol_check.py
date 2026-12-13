"""Which hosts are running an operating system nobody patches any more.

This is the exposure the confidence resolver structurally cannot express. It
asks "is this build below the published fix", and for an end-of-life release
there is no fix to be below - so a CVE against a dead OS resolves to
CONFIRMED_ABSENT or PRESENT_VERSION_UNKNOWN exactly like a patched host, and
the board says nothing.

Every collector here is blind to it in the same way. Red Hat, Amazon and Ubuntu
publish advisories only for supported releases, so the feeds go quiet on a dead
release and quiet reads as clean.

    python -m app.jobs.eol_check
"""
from __future__ import annotations

import logging
from collections import Counter, defaultdict
from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import Collector
from app.core.eol import RUNTIME_NAMES, RuntimeSupport, is_eol, release_of, runtime_release
from app.models import Asset, JobRun

log = logging.getLogger("exposurewall.eol")

JOB_NAME = "eol-check"
API = "https://endoflife.date/api/{product}.json"


class _Fetcher(Collector):
    """The retrying HTTP client from Collector, with no feed of its own."""

    name = "endoflife.date"
    lane = "vendor_advisory"

    def fetch(self):  # pragma: no cover - never used
        return []


def cycles_for(http: _Fetcher, product: str) -> dict[str, object]:
    """cycle -> eol value, as endoflife.date publishes it."""
    try:
        payload = http.get(API.format(product=product))
    except Exception as exc:
        log.warning("endoflife.date %s unreadable: %s", product, str(exc)[:120])
        return {}
    return {str(c.get("cycle")): c.get("eol") for c in (payload or []) if c.get("cycle")}


def estate_releases(session: Session) -> dict[tuple[str, str], set[str]]:
    """(product, cycle) -> hostnames, by each host's DOMINANT stream.

    Not "any package with an el7 tag makes an el7 host". 38 hosts here carry
    927 el9 packages and one or two el7 ones - `libnl` and `falcon-sensor`,
    third-party builds made against the older stream and installed on RHEL 9.
    Counting any tag reported 38 machines on a release that died in 2024 and
    none of them existed. On a board whose job is to be believed, a false
    "nobody patches these 38 hosts" is worse than saying nothing.

    The console's own OS string wins wherever it places the host, because it
    describes the machine rather than one package built for it.
    """
    # Counts PACKAGES, not distinct versions. Selecting (hostname, version)
    # collapses every package sharing a build into one row, so a host with 900
    # packages at one el9 build and two el7 stragglers counts 1 against 2 and
    # comes out el7. Including the product name is what makes the count mean
    # "how much of this host is built for that stream".
    tags: dict[str, Counter] = defaultdict(Counter)
    os_strings: dict[str, str] = {}
    for hostname, _product, version, os_release in session.execute(
        select(Asset.hostname, Asset.product, Asset.version, Asset.os_release).distinct()
    ).all():
        if os_release:
            os_strings.setdefault(hostname, os_release)
        placed = release_of(version, None)
        if placed:
            tags[hostname][placed] += 1

    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for hostname in set(tags) | set(os_strings):
        from_os = release_of(None, os_strings.get(hostname))
        if from_os:
            out[from_os].add(hostname)
            continue
        counts = tags.get(hostname)
        if counts:
            out[counts.most_common(1)[0][0]].add(hostname)
    return out


def estate_runtimes(session: Session) -> dict[tuple[str, str], set[str]]:
    """(runtime, cycle) -> hostnames, for third-party runtime builds only
    (app/core/eol.runtime_release): ("php", "7.4") -> {"demo-file-03", ...}."""
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for hostname, product, version in session.execute(
        select(Asset.hostname, Asset.product, Asset.version)
        .where(Asset.product.ilike("%php%")).distinct()
    ).all():
        placed = runtime_release(product, version)
        if placed:
            out[placed].add(hostname)
    return out


def run(session: Session, today: date | None = None) -> dict:
    http = _Fetcher()
    found = estate_releases(session)

    catalogues: dict[str, dict[str, object]] = {}
    for product, _cycle in found:
        if product not in catalogues:
            catalogues[product] = cycles_for(http, product)

    unsupported: list[dict] = []
    supported = 0
    unknown: list[dict] = []
    for (product, cycle), hosts in sorted(found.items()):
        eol_value = catalogues.get(product, {}).get(cycle)
        verdict = is_eol(eol_value, today)
        row = {"product": product, "cycle": cycle,
               "hosts": len(hosts), "eol": eol_value}
        if verdict is True:
            unsupported.append(row)
        elif verdict is False:
            supported += len(hosts)
        else:
            # The source did not say. Calling a supported host unsupported is
            # its own kind of wrong, so it is reported separately.
            unknown.append(row)

    unsupported.sort(key=lambda r: -r["hosts"])

    # Runtimes installed from outside the distribution: the Wall lists the
    # dead ones beside the dead OS releases, and the resolver reads
    # `runtime_cycles` to say so on every finding they leave undecided.
    runtimes = estate_runtimes(session)
    runtime_cycles: dict[str, dict[str, object]] = {}
    for product, _cycle in runtimes:
        if product not in runtime_cycles:
            runtime_cycles[product] = cycles_for(http, product)
    runtimes_unsupported = []
    on_dead_runtime: set[str] = set()
    for (product, cycle), hosts in sorted(runtimes.items()):
        eol_value = runtime_cycles.get(product, {}).get(cycle)
        if is_eol(eol_value, today) is True:
            on_dead_runtime |= hosts
            runtimes_unsupported.append({
                "product": RUNTIME_NAMES.get(product, product), "cycle": cycle,
                "hosts": len(hosts), "eol": eol_value, "kind": "runtime",
                "hostnames": sorted(hosts)[:50],
                "note": "Third-party build (deb.sury.org): the distribution does not patch it, "
                        "and upstream stopped fixing this release",
            })
    runtimes_unsupported.sort(key=lambda r: -r["hosts"])
    on_dead_os = {h for (product, cycle), hosts in found.items()
                  if is_eol(catalogues.get(product, {}).get(cycle), today) is True for h in hosts}
    return {
        "generated_at": date.today().isoformat(),
        "hosts_on_unsupported_releases": sum(r["hosts"] for r in unsupported),
        "hosts_on_supported_releases": supported,
        "releases_unsupported": unsupported,
        "releases_unknown": unknown,
        "releases_seen": len(found),
        "runtimes_unsupported": runtimes_unsupported,
        "hosts_on_unsupported_runtimes": len(on_dead_runtime),
        # Distinct hosts on either: one machine on a dead OS AND a dead PHP is
        # one unpatchable host, not two.
        "hosts_unpatchable": len(on_dead_os | on_dead_runtime),
        "runtime_cycles": runtime_cycles,
    }


def runtime_support(session: Session) -> RuntimeSupport | None:
    """The runtime end-of-life dates the last good eol-check run read, or None.

    Stored, not fetched: the resolver and the pages must never depend on
    endoflife.date being up. A run from before runtimes were checked has none.
    """
    record = session.execute(
        select(JobRun)
        .where(JobRun.job == JOB_NAME, JobRun.status == "ok")
        .order_by(JobRun.started_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    cycles = (record.summary or {}).get("runtime_cycles") if record else None
    return RuntimeSupport(cycles) if cycles else None


def run_and_store(session: Session, trigger: str = "manual") -> dict:
    from app.jobs.reconcile import _json_safe, _utcnow

    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(),
                    status="running")
    session.add(record)
    session.commit()
    try:
        report = run(session)
        record.status = "ok"
    except Exception as exc:
        log.exception("EOL check failed")
        record.status = "error"
        record.error = str(exc)[:300]
        report = {"error": str(exc)[:300]}
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(report)
        session.commit()
    return report


if __name__ == "__main__":  # python -m app.jobs.eol_check
    from app.db import init_db, session_scope

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        out = run_and_store(s)

    print(f"releases seen in the estate : {out.get('releases_seen')}")
    print(f"hosts on supported releases : {out.get('hosts_on_supported_releases'):,}")
    print(f"hosts NOBODY patches        : {out.get('hosts_on_unsupported_releases'):,}")
    for row in out.get("releases_unsupported", []) + out.get("runtimes_unsupported", []):
        print(f"    {row['hosts']:>4} host(s)  {row['product']} {row['cycle']}"
              f"  (end of life {row['eol']})")
    if out.get("releases_unknown"):
        print("  no published end-of-life date:")
        for row in out["releases_unknown"]:
            print(f"    {row['hosts']:>4} host(s)  {row['product']} {row['cycle']}")
