"""OSV.dev: is any version we actually ship a known-malicious release?

THE QUESTION THIS ASKS, AND WHY IT IS A DIFFERENT ONE. The GitHub malware feed
on the other half of this board watches a stream: ~33 advisories a day, and we
match them against the inventory as they arrive. That is "what is new, does it
concern us", and it has the failure mode every stream has -- if the pipeline
does not run, the window moves on without us.

This inverts it. It takes the dependency inventory we already hold and asks OSV
directly: of these 20,000 package versions, which are known bad? Nothing has to
have been published recently, and no run has to have happened on any particular
day. The two are complements, not duplicates.

VERSIONS ARE SENT, AND THAT IS THE WHOLE POINT. A MAL- record names a specific
poisoned release, not a bad package. Matching on NAME alone against this
inventory returns 30 hits, and every one checked was a version either side of
the compromised one -- chalk's poisoned release is 5.6.1 and we hold 4.1.1;
ansi-styles' is 6.2.2 and we hold 6.2.1 and 6.2.3. Thirty P1 alerts, none real.

Sending the version makes OSV do the comparison server-side, with the right
semantics for each ecosystem -- semver for npm, PEP 440 for PyPI, Maven's own
ordering -- so this file implements no version arithmetic at all. That was going
to be the bulk of the work and the home of most of the bugs.

ONLY MAL- RECORDS. OSV also returns ordinary CVE advisories for most of these
packages; 790 of the inventory's names carry at least one. Those are the
Advisories view's job and are deliberately discarded here, because mixing "this
has a vulnerability" into "this is malware" is the exact conflation the board
spent a lot of effort separating.

WHAT IT CANNOT ANSWER IS COUNTED, NOT DROPPED. A row with no version, or in an
ecosystem OSV has no name for, cannot be asked about -- and a sweep that quietly
skipped those would report a reassuring zero that means nothing. Every such row
is counted and returned in `unevaluated`, so the page can say how much of the
inventory the answer actually covers.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

API = "https://api.osv.dev/v1/querybatch"
VULN_API = "https://api.osv.dev/v1/vulns/"

# Checkmarx's packageRepository -> OSV's ecosystem. Checked against the live API
# one by one: an ecosystem OSV does not know is a hard 400 for the WHOLE batch,
# not a skipped row, so a wrong name here would take the entire sweep down.
#
# Yarn and Npm are both the npm registry; Gradle and Maven both resolve Maven
# coordinates. Bower has no OSV ecosystem at all -- it is a retired package
# manager and 14 rows of this inventory -- so it is left out deliberately and
# lands in `unevaluated` rather than being mapped to something approximate.
ECOSYSTEMS = {
    "Npm": "npm",
    "Yarn": "npm",
    "Maven": "Maven",
    "Gradle": "Maven",
    "Nuget": "NuGet",
    "Pip": "PyPI",
    "GoModules": "Go",
    "Composer": "Packagist",
}

# 1,000 queries came back in 2.5s and 500 in 1.3s, so the request is dominated by
# round trips rather than size. The whole inventory is ~20 batches either way;
# this keeps it to one connection per second rather than hammering a free
# service that owes us nothing.
BATCH = 1000

TIMEOUT = 180
USER_AGENT = "exposure-dashboard/1.0 (+vulnerability management)"

# OSV returned a single 503 on the very first live sweep: 20 of 21 batches
# succeeded and one did not, which the unevaluated count reported honestly as a
# 1,000-version blind spot. Honest is not the same as good -- a free service
# will do that occasionally, and a 5% hole every run is not worth carrying when
# three attempts closes it.
RETRIES = 3
BACKOFF = 3.0


def available() -> bool:
    """No credentials. OSV is a free, unauthenticated public API."""
    return True


def _query(queries: list[dict]) -> list[dict]:
    """One batch, retried on the failures that are worth retrying.

    5xx and 429 are the service having a moment; a 400 is us sending something
    it will reject every time -- an unknown ecosystem rejects the WHOLE batch --
    so that one is raised immediately rather than hammered three times.
    """
    body = json.dumps({"queries": queries}).encode()
    last: Exception | None = None

    for attempt in range(1, RETRIES + 1):
        req = urllib.request.Request(
            API, data=body,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return json.load(resp).get("results", [])
        except urllib.error.HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                raise
            last = exc
        except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
            last = exc
        if attempt < RETRIES:
            time.sleep(BACKOFF * attempt)

    raise RuntimeError(f"OSV batch failed after {RETRIES} attempts: {last}")


def _match_basis(record: dict) -> tuple[str, list[str]]:
    """HOW the record matched, which is the difference between a finding and a
    lead, and was invisible until a real row needed triaging.

    OSV records come in three strengths and the view must not render them alike:

      exact    affected[].versions lists the poisoned releases. We hold one.
      range    affected[].ranges gives introduced/fixed. OSV computed that our
               version falls inside it -- fsevents is introduced 1.0.0, fixed
               1.2.11, and we hold 1.1.3. Still a finding.
      package  Neither. The record flags the PACKAGE, so every version matches,
               including versions that cannot contain the malicious code.
               bable-loader is this: npm removed the malicious 1.0.0 and 1.0.1
               in 2017 and left an empty "security holding package" at
               0.0.1-security, which is what we actually resolve. The reference
               is real, the running code is not.

    `package` is the one a human has to look at. It is not a false positive --
    somebody did add a package that was pulled for malware -- but it does not
    mean malware is executing, and a view that renders it identically to an
    exact hit is telling the reader something untrue.
    """
    versions: list[str] = []
    ranges: list[str] = []
    unbounded = False
    for aff in record.get("affected") or []:
        versions.extend(aff.get("versions") or [])
        for rng in aff.get("ranges") or []:
            events = rng.get("events") or []
            intro = next((e["introduced"] for e in events if "introduced" in e), None)
            fixed = next((e["fixed"] for e in events if "fixed" in e), None)
            # ">=0 with no fix" is a whole-package flag wearing a range's
            # clothes: it matches every version that has ever existed, so it
            # narrows nothing. bable-loader is exactly this, and reading it as a
            # version range would have called an inert npm stub a finding.
            if (intro in (None, "0")) and not fixed:
                unbounded = True
                continue
            if intro or fixed:
                ranges.append(f">={intro or '0'}" + (f" <{fixed}" if fixed else ""))
    if versions:
        return "exact", versions[:8]
    if ranges:
        return "range", ranges[:4]
    return "package", ["all versions"] if unbounded else []


def _record(osv_id: str, memo: dict) -> dict:
    """One OSV record, fetched once however many packages it covers.

    querybatch returns ids only, so the affected-version detail needs this
    second call. Bounded by the number of HITS, not by the inventory -- four
    today -- so it costs four requests, not twenty thousand.
    """
    if osv_id in memo:
        return memo[osv_id]
    req = urllib.request.Request(VULN_API + osv_id, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            memo[osv_id] = json.load(resp)
    except (urllib.error.URLError, OSError, ValueError):
        # A record we could not read is reported as unknown rather than
        # defaulting to the strongest or weakest reading.
        memo[osv_id] = {}
    return memo[osv_id]


def _targets(packages: list[dict]) -> tuple[list[tuple], list[dict]]:
    """Split the inventory into what can be asked about and what cannot.

    A package can occur in multiple projects. Asking once and fanning the answer back out over the projects
    is the difference between 20 batches and 40.
    """
    askable: dict[tuple, None] = {}
    unevaluated: list[dict] = []

    for p in packages:
        name = p.get("packageName")
        version = p.get("packageVersion")
        repo = p.get("packageRepository")
        eco = ECOSYSTEMS.get(repo)
        if not name:
            continue
        if eco is None:
            unevaluated.append({"name": name, "version": version, "repository": repo,
                                "reason": f"no OSV ecosystem for {repo or 'unknown repository'}"})
            continue
        if not version:
            unevaluated.append({"name": name, "version": None, "repository": repo,
                                "reason": "inventory row has no version"})
            continue
        askable[(eco, name, str(version))] = None

    return list(askable), unevaluated


def sweep(packages: list[dict]) -> dict:
    """Ask OSV about every version this estate holds. Read-only.

    Returns the malicious hits with the projects that pull them, plus an honest
    account of what could not be asked and what the lookup itself failed on.
    """
    started = time.time()
    askable, unevaluated = _targets(packages)

    # name -> the inventory rows holding it, so a hit can name its projects
    # without scanning the inventory again.
    by_key: dict[tuple, list[dict]] = {}
    for p in packages:
        if p.get("packageName") and p.get("packageVersion"):
            by_key.setdefault((p["packageName"], str(p["packageVersion"])), []).append(p)

    hits: list[dict] = []
    failed: list[dict] = []
    calls = 0
    records: dict[str, dict] = {}

    for i in range(0, len(askable), BATCH):
        chunk = askable[i:i + BATCH]
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v}
                   for e, n, v in chunk]
        try:
            results = _query(queries)
            calls += 1
        except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
            # A failed BATCH is not a clean batch. Every version in it is
            # recorded as unanswered rather than silently counted as safe.
            failed.extend({"name": n, "version": v, "repository": e,
                           "reason": f"lookup failed: {exc}"} for e, n, v in chunk)
            continue

        for (eco, name, version), res in zip(chunk, results):
            mal = [v["id"] for v in (res.get("vulns") or [])
                   if str(v.get("id", "")).startswith("MAL-")]
            if not mal:
                continue
            rows = by_key.get((name, version), [])
            projects = sorted({r.get("projectName") for r in rows if r.get("projectName")})
            # WHEN THE EVIDENCE WAS TAKEN, carried because a hit is only as
            # current as the scan that found it: bable-loader's project was last
            # scanned in June, so "we ship this" means "we shipped this in June".
            # The OLDEST scan across the projects holding it is the honest
            # figure -- the weakest evidence is what the row rests on.
            scans = sorted(r["scanDate"] for r in rows if r.get("scanDate"))
            basis, evidence = _match_basis(_record(mal[0], records))
            hits.append({
                # How strong the match is -- see _match_basis. "package" means
                # the record flags the package rather than any version, so this
                # is a reference worth checking, not proof of running malware.
                "match_basis": basis,
                "affected": evidence,
                "ecosystem": eco,
                "repository": (rows[0].get("packageRepository") if rows else None),
                "name": name,
                "version": version,
                "osv_ids": mal,
                "url": f"https://osv.dev/vulnerability/{mal[0]}",
                "projects": projects,
                "project_count": len(projects),
                "direct": sum(1 for r in rows if r.get("relation") == "Direct"),
                "used": sum(1 for r in rows if r.get("usage") == "Used"),
                "dev_only": all(r.get("isDevDependency") for r in rows) if rows else False,
                "relation": (rows[0].get("relation") if rows else None),
                "usage": (rows[0].get("usage") if rows else None),
                "oldest_scan": scans[0] if scans else None,
                "newest_scan": scans[-1] if scans else None,
                "release_date": (rows[0].get("releaseDate") if rows else None),
            })

    # Worst first: something used, direct, and in many projects is the one to
    # pull the build for.
    # Version-specific matches first: an exact or in-range hit is a finding, a
    # whole-package hit is a lead. Within each, the usage ordering decides.
    _STRENGTH = {"exact": 0, "range": 1, "package": 2}
    hits.sort(key=lambda h: (_STRENGTH.get(h["match_basis"], 3), -h["used"],
                             -h["direct"], -h["project_count"], h["name"]))

    return {
        "hits": hits,
        "malicious_versions": len(hits),
        # Counted separately because they mean different things on the page.
        "version_specific": sum(1 for h in hits if h["match_basis"] in ("exact", "range")),
        "package_level": sum(1 for h in hits if h["match_basis"] == "package"),
        "versions_checked": len(askable),
        "inventory_rows": len(packages),
        "unevaluated": unevaluated + failed,
        "unevaluated_count": len(unevaluated) + len(failed),
        "lookup_failures": len(failed),
        "calls": calls,
        "elapsed_s": round(time.time() - started, 1),
    }
