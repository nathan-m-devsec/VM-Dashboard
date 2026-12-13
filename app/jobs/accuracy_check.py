"""Does the board still agree with what it can be checked against?

Wrong numbers on the board used to be found by hand: an audit, or a
comparison against Rapid7's own reports - PrintDemon on 222 Notepad rows,
Tomcat counted from 9.0.43 for a flaw that starts at 9.0.76, two PHP 7.4 web
servers nobody had looked at. This runs those comparisons on every full
refresh, after the last resolve, so a regression shows the next morning
instead of in an audit.

Three parts, all read-only:

  * KEV findings against Rapid7. For every CVE on a KEV list that the board
    holds, the hosts it counts against the hosts Rapid7's checks report.
    Rapid7 is independent of the version comparison, so a wide gap in either
    direction is a review item - "board higher" may be false positives,
    "board lower" may be misses. Where Rapid7 reports nothing the CVE is not
    comparable (it may have no check), and is counted, not judged.
  * Every other CVE, the same way. KEV is 137 CVEs; the 2011 BEAST flaw read
    vulnerable on 980 Chrome hosts against Rapid7's 26, outside it. Too many disagree for each to be a warning - Rapid7's checks lag a
    new release by days - so this part warns on a FALL in agreement against
    recent checks, and lists the widest gaps.
  * PHP, host by host. Every host running PHP itself, where its build came
    from (the distribution, deb.sury.org, PHP's own), its branch, whether that
    branch still gets fixes, and its verdict on each exploited PHP CVE, beside
    what Rapid7 says. A host the board clears while Rapid7 reports the CVE on
    it is the one thing here marked as an error.
  * Invariants: KEV CVEs still on another source's record after two weeks;
    machines stored under two spellings.

The output is a review queue, not a verdict: the board and Rapid7 can both be
right about different things (a JRE Rapid7 finds on disk that the inventory
never listed). `attention` is red where the PHP panel has a contradiction or
the check could not compare (no recent Rapid7 data, or far fewer CVEs compared
than usual), amber where a KEV finding is on the review queue, green
otherwise; `attention_reasons` says which. A check that compared nothing used
to read green.

Where the board is the higher, the hosts it holds on their own distribution's
word - a package build below the fix in that distribution's advisory for the
host's release, which Rapid7 does not report yet - are set aside before the
counts are compared, and listed as explained (_own_distribution). So are
hosts on early builds of a fixed Chrome major that Rapid7's check does not
catch, where Rapid7 reports no host on that major below the fix
(_rapid7_chrome_gap), and hosts Rapid7 has not scanned since the CVE was
published (_scanned_before).

    python -m app.jobs.accuracy_check
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.confidence import (CveView, _as_upstream, _asset_verdict, _short_host,
                                 is_distro_build)
from app.core.eol import is_eol, is_third_party_build
from app.core.matching import display_name, is_chromium_family, product_key, vendor_key
from app.jobs.audit_absent import _plane_indexes
from app.models import Confidence, Cve, Finding, JobRun, KevEntry

log = logging.getLogger("exposurewall.audit.accuracy")

JOB_NAME = "accuracy-check"

# A gap is a review item when it is wider than this many hosts AND this share
# of the larger count. Small differences are timing: Rapid7 scans and the
# inventory sweep do not land on the same minute. Half the larger count let
# 220 against 110 pass; at 30%, 3 of 137 KEV CVEs were to review
# against 1 at 50% (at 3 hosts and 20%, 7, most of them 8 against 4).
MIN_GAP_HOSTS = 5
MIN_GAP_SHARE = 0.3
STALE_RECORD_DAYS = 14
# Fewer CVEs compared than this share of the most of the last few good checks
# is a check that lost its data (a Rapid7 feed, the findings), not an estate
# that improved overnight.
MIN_COMPARED_SHARE = 0.5
BASELINE_CHECKS = 7
# Agreement outside KEV this many points below the recent checks' median is a
# regression to look at; the widest gaps are listed, a few per product.
AGREEMENT_DROP_POINTS = 5.0
BEYOND_EXAMPLES = 25
BEYOND_PER_PRODUCT = 3

# PHP itself, not the PHP libraries a distribution packages beside it
# (php-composer-*, php-codesniffer): php, php8.3, php8.3-cli, php7.4-fpm,
# libapache2-mod-php7.4, libphp8.3-embed, RHEL's php-cli. PHP's own build on a
# Mac is vendor "PHP", product "PHP".
_PHP_RUNTIME = re.compile(r"^(?:libapache2-mod-|lib)?php(?:\d+\.\d+)?"
                          r"(?:-(?:cli|fpm|cgi|common|embed))?$", re.I)


def _source(asset) -> str:
    version = str(asset.version or "")
    if is_third_party_build(version):
        return "deb.sury.org" if "sury" in version.lower() else "third party"
    if "ubuntu" in version or vendor_key(asset.vendor) == "ubuntu":
        return "Ubuntu"
    if re.search(r"\.el\d", version):
        return "Red Hat"
    if "amzn" in version:
        return "Amazon Linux"
    return "PHP (upstream)"


def _branch(asset) -> str | None:
    m = re.search(r"php(\d+\.\d+)", str(asset.product or ""), re.I)
    if m:
        return m.group(1)
    view = _as_upstream(asset)
    m = re.match(r"(?:\d+:)?(\d+\.\d+)", str(view.version or ""))
    return m.group(1) if m else None


def _is_php_cve(cve: Cve) -> bool:
    return product_key(cve.product) == "php" or vendor_key(cve.vendor) == "php"


# Rapid7 check prefixes that are a distribution's package checks.
_DISTRIBUTION_CHECKS = ("ubuntu", "debian", "redhat", "red_hat", "rocky", "alma", "amazon",
                        "centos", "oracle_linux", "oraclelinux", "suse", "sles", "fedora")
_DISTRIBUTION_VENDORS = {"redhat", "ubuntu", "canonical", "amazon", "debian", "rocky",
                         "almalinux", "linux", "suse", "fedora"}


def _rapid7_checks_this_product(reports, view) -> bool:
    """Is there a Rapid7 check for what the board counts? HTTP/2 Rapid Reset
    (CVE-2023-44487): 213 Tomcat hosts on the board, and Rapid7's only check
    for it an Ubuntu package check on one host - Rapid7 does not check Tomcat
    for it, so "213 against 1" says nothing. Distribution checks
    compare only with a distribution's package."""
    names = {str(p).lower() for p in reports.products_for(view)}
    if not names:
        return False
    distro_only = all(n.startswith(_DISTRIBUTION_CHECKS) for n in names)
    return not distro_only or vendor_key(view.vendor) in _DISTRIBUTION_VENDORS


# The browsers a Chromium advisory reaches. The board judges Edge and Brave
# against Chrome's fix on the shared major; Rapid7 raises the CVE under each
# browser's own check, and its Edge check lags Microsoft's release. Counted
# in, 357 hosts (Chrome 134, Edge 184) stood against Rapid7's 139 Chrome
# reports on a dozen new CVEs: a browser Rapid7 has no report
# under for the CVE is left out of the board's side.
_SIBLINGS = ("chrome", "edge", "brave")


def _by_product(rows) -> dict[str, int] | None:
    """The board's affected hosts per product, from the finding's own line
    ("Microsoft Edge 184, Google Chrome 134, Unknown Brave 3"), or its one
    affected product where that is not the CVE's. None where a finding names
    neither: its hosts may be any of the browsers."""
    out: dict[str, int] = defaultdict(int)
    for f in rows:
        if f.confidence != Confidence.VULNERABLE.value or not f.asset_count:
            continue
        evidence = f.evidence or {}
        line = str(evidence.get("affected_hosts_by_product") or "")
        if line:
            for part in line.split(", "):
                name, _, n = part.rpartition(" ")
                if name and n.isdigit():
                    out[name.lower()] += int(n)
        elif evidence.get("affected_product"):
            out[str(evidence["affected_product"]).lower()] += f.asset_count
        else:
            return None
    return out


def _only_on(view, rows, indexes, siblings) -> set | None:
    """Board hosts whose only affected browser is one of `siblings`, or None
    where the plane indexes are not to hand.

    The by-product line counts a host under every browser it runs, so taking
    Edge's count off the host total took off the Chrome hosts that also run
    Edge: Chrome 157 (CVE-2026-121030) read 266 board hosts against Rapid7's
    690, "possible misses", when all 690 were on the board among 879 Chrome
    hosts."""
    if not indexes:
        return None
    planes = {getattr(f, "plane", None) for f in rows if f.confidence == Confidence.VULNERABLE.value}
    kept, dropped = set(), set()
    for plane in planes:
        index = indexes.get(plane)
        if index is None:
            return None
        for a in index.for_cve(view):
            if _asset_verdict(a, view) is not True:
                continue
            name = str(display_name(a.vendor, a.product) or a.product or "").lower()
            (dropped if any(s in name for s in siblings) else kept).add(_short_host(a.hostname))
    return dropped - kept


def _comparison(view, rows, reports, estate, indexes=None) -> tuple[int, int, list[str]] | None:
    """(board hosts, Rapid7 hosts, the browsers left out of the board's side),
    or None when Rapid7 has no check for what the board counts."""
    board = sum(f.asset_count or 0 for f in rows if f.confidence == Confidence.VULNERABLE.value)
    # Under the CVE's own product or another's: Spring4Shell's 287 reports
    # all say "spring", and the check called it "no Rapid7 report" while
    # the board said 0.
    rapid7 = len((reports.hosts_reporting(view) | set(reports.elsewhere(view))) & estate)
    if not rapid7 or not _rapid7_checks_this_product(reports, view):
        return None
    left_out = []
    by = _by_product(rows)
    chromium = is_chromium_family(view.product)
    if not by or not (chromium or len(by) > 1):
        return max(board, 0), rapid7, left_out
    named = {str(p).lower() for h, ps in reports.products_by_host(view).items()
             if h in estate for p in ps}
    if chromium:
        unchecked = [s for s in _SIBLINGS if not any(s in p for p in named)]
        counted = 0
        for sibling in unchecked:
            for name, n in by.items():
                if sibling in name:
                    counted += n
                    left_out.append(f"{name} {n}")
        if counted:
            only = _only_on(view, rows, indexes, unchecked)
            board -= counted if only is None else len(only)
    else:
        out = _unchecked(view.product, by, named)
        # Rapid7 reports the CVE here, so a board left with nothing means the
        # names did not line up, not that every host was another product's.
        if out and board - sum(out.values()) > 0:
            for name, n in out.items():
                board -= n
                left_out.append(f"{name} {n}")
    return max(board, 0), rapid7, left_out


# Vendor and platform words: "Microsoft .NET" must not pass as checked
# because Rapid7 names "microsoft-visual_studio".
_VENDOR_WORDS = {"microsoft", "google", "linux", "ubuntu", "debian", "redhat", "red", "hat",
                 "unknown", "apple", "oracle", "apache", "mozilla", "adobe", "ibm", "cisco",
                 "vmware", "the"}


def _words(name: str) -> set[str]:
    """A name's distinctive words, and the name run together: "Apple Mac OS X"
    must meet Rapid7's "apple-osx-webkit" through "macosx"."""
    parts = [w for w in re.split(r"[^a-z0-9]+", name.lower()) if w and w not in _VENDOR_WORDS]
    words = {w for w in parts if len(w) >= 3 and not w.isdigit()}
    joined = "".join(parts)
    return words | ({joined} if len(joined) >= 3 and not joined.isdigit() else set())


def _unchecked(own: str, by: dict[str, int], named: set[str]) -> dict[str, int]:
    """The products in a finding's by-product line that Rapid7 has no check
    under for the CVE. Node2Shell (CVE-2026-111497): NVD lists Node, .NET and
    brotli; the board held 259 hosts (Node 132, .NET 111, brotli 46) against
    Rapid7's 133, whose checks are Node's, Visual Studio's and a Red Hat
    package's - it has no check for the .NET runtime. Linux
    packages count as checked where Rapid7 has a distribution check. Nothing is
    left out unless Rapid7 names the CVE's own product: its names are often a
    bulletin's ("msft", "mfsa2026-118"), and those say nothing about which
    products it checks."""
    theirs = set().union(*(_words(p) for p in named)) if named else set()
    distro = any(p.startswith(_DISTRIBUTION_CHECKS) for p in named)

    def checked(name: str) -> bool:
        if distro and name.split(" ", 1)[0] in _DISTRIBUTION_VENDORS | {"linux"}:
            return True
        return any(a in b or b in a for a in _words(name) for b in theirs)

    if not checked(own):
        return {}
    out = {name: n for name, n in by.items() if not checked(name)}
    return out if len(out) < len(by) else {}


def _board_only(view, rows, reports, indexes):
    """(host, row) for each inventory row the board holds vulnerable on a host
    Rapid7 does not report for the CVE."""
    planes = {f.plane for f in rows if f.confidence == Confidence.VULNERABLE.value}
    reported = {_short_host(h) for h in reports.hosts_reporting(view) | set(reports.elsewhere(view))}
    for plane in planes:
        index = indexes.get(plane)
        for a in index.for_cve(view) if index is not None else ():
            host = _short_host(a.hostname)
            if host not in reported and a.version and _asset_verdict(a, view) is True:
                yield host, a


def _update_key(cve) -> tuple | None:
    """What the record says fixes the CVE: vendor, product, fixed builds and
    every range end. Two CVEs with the same key are fixed by the same update."""
    ends = {(str(r.get("product") or "").lower(), str(r.get("end_excluding") or ""),
             str(r.get("end_including") or "")) for r in cve.affected_ranges or []
            if r.get("end_excluding") or r.get("end_including")}
    fixed = tuple(sorted(str(v) for v in cve.fixed_versions or []))
    if not ends and not fixed:
        return None
    return ((cve.vendor or "").lower(), (cve.product or "").lower(), fixed, tuple(sorted(ends)))


def _same_updates(session, reports) -> tuple[dict, dict]:
    """(update key -> the CVEs Rapid7 reports with it, host -> the CVEs Rapid7
    reports there), for _same_update."""
    by_host: dict[str, set] = defaultdict(set)
    for (host, cid), ps in reports.pairs.items():
        if ps:
            by_host[_short_host(host)].add(cid)
    ids = sorted({c for cids in by_host.values() for c in cids})
    by_key: dict[tuple, set] = defaultdict(set)
    for i in range(0, len(ids), 10_000):
        for cve in session.execute(select(Cve).where(Cve.cve_id.in_(ids[i:i + 10_000]))).scalars():
            key = _update_key(cve)
            if key:
                by_key[key].add(cve.cve_id)
    return by_key, by_host


def _siblings(view, updates) -> set:
    """CVEs Rapid7 reports somewhere that the same update fixes as `view`."""
    key = _update_key(view) if updates else None
    return (updates[0].get(key, set()) - {view.cve_id}) if key else set()


def _same_update(view, rows, reports, indexes, updates) -> set:
    """Board hosts Rapid7 does not report for the CVE but does report for one
    the same update fixes. Rapid7's check for one CVE of a bulletin can cover
    fewer builds than its check for the next: CVE-2026-54117 and -54118 share
    every SQL Server fix, Rapid7 reports -54118 on SQL Server 2019 and 2022
    hosts and -54117 on none of them. Rapid7 itself says those
    hosts are below that update."""
    siblings = _siblings(view, updates)
    if not siblings:
        return set()
    by_host = updates[1]
    return {host for host, _a in _board_only(view, rows, reports, indexes)
            if by_host.get(host, set()) & siblings}


def _own_distribution(view, rows, reports, indexes) -> int:
    """Board hosts Rapid7 does not report that the board holds on their own
    distribution's fix: a distribution's build is judged by nothing else
    (confidence.evidence_for), so the host's package is below the build Red
    Hat or Canonical names as the fix for that release. Rapid7's silence there
    is Rapid7 not having caught up with the advisory. Node2Shell
    (CVE-2026-111497) read amber every day over 47 RHEL and Ubuntu libbrotli
    builds below their vendors' own fixes. A version compared
    with an upstream release stays the board's own reading, and is compared."""
    return len(_own_distribution_hosts(view, rows, reports, indexes))


def _own_distribution_hosts(view, rows, reports, indexes) -> set:
    return {host for host, a in _board_only(view, rows, reports, indexes)
            if is_distro_build(a) and not is_third_party_build(a)}


def _major(version) -> int | None:
    m = re.match(r"(\d+)\.", str(version or ""))
    return int(m.group(1)) if m else None


def _rapid7_chrome_gap(view, rows, reports, indexes) -> set:
    """Board hosts Rapid7 does not report that run Google Chrome on the fix's
    own major, below the fix, where Rapid7 reports none of the estate's hosts
    on that major - only older ones.

    Chrome 157's CVE-2026-125350 (fixed in 157.0.8103.50) read 413
    board hosts against Rapid7's 10: 298 hosts on 157.0.8103.38-.40, none of
    them flagged, and all 10 Rapid7 flagged on Chrome 156 or older.
    Rapid7's check does not catch the early builds of the fixed major; the
    board's reading of them is the plain version comparison. Where Rapid7 does
    report a host on that major below the fix, its check covers the early
    builds and nothing is set aside. A reported host since updated past the
    fix says nothing either way (ACMEUK-LAP-DEMO-606, now on 157.0.8103.51)."""
    if not indexes or not is_chromium_family(view.product):
        return set()
    fixes = [_major(r.get("end_excluding")) for r in view.affected_ranges or []
             if product_key(r.get("product")) in ("chrome", "googlechrome")]
    fixes += [_major(v) for v in view.fixed_versions or []]
    fix_major = max((m for m in fixes if m), default=None)
    if fix_major is None:
        return set()
    reported = {_short_host(h) for h in reports.hosts_reporting(view) | set(reports.elsewhere(view))}
    planes = {f.plane for f in rows if f.confidence == Confidence.VULNERABLE.value}
    for plane in planes:
        index = indexes.get(plane)
        for a in index.for_cve(view) if index is not None else ():
            if (_is_chrome(a) and _short_host(a.hostname) in reported
                    and _major(a.version) == fix_major and _asset_verdict(a, view) is True):
                return set()
    return {host for host, a in _board_only(view, rows, reports, indexes)
            if _is_chrome(a) and _major(a.version) == fix_major}


def _is_chrome(asset) -> bool:
    return "chrome" in str(display_name(asset.vendor, asset.product) or asset.product or "").lower()


def _naive(when):
    return when.replace(tzinfo=None) if when is not None and when.tzinfo else when


def _scanned_before(view, rows, reports, indexes, published) -> set:
    """Board hosts Rapid7 does not report whose last Rapid7 scan is older than
    the CVE: Rapid7 cannot have a verdict on a host it has not assessed since
    the flaw was published. 74 hosts on Chrome 156.0.8078.48, last scanned
    days before CVE-2026-125350 was published, stood against it. The board's count of them is the inventory's version against the
    fix; Rapid7's silence there is not a second opinion."""
    published = _naive(published)
    if published is None:
        return set()
    return {host for host, a in _board_only(view, rows, reports, indexes)
            if a.last_scanned_at is not None and _naive(a.last_scanned_at) < published}


def _aside_kinds(view, cve, rows, reports, indexes, aside) -> tuple[int, int]:
    """How many board-only hosts were the Chrome gap, and how many not scanned
    since the CVE, for the row's wording. Nothing set aside: (0, 0)."""
    if not aside:
        return 0, 0
    return (len(_rapid7_chrome_gap(view, rows, reports, indexes)),
            len(_scanned_before(view, rows, reports, indexes, getattr(cve, "published_at", None))))


def _compare(view, rows, reports, estate, indexes, updates=None,
             published=None) -> tuple[int, int, list[str], int] | None:
    """_comparison, and the board-only hosts set aside where the board is the
    higher (_own_distribution, _same_update, _rapid7_chrome_gap,
    _scanned_before): (board, Rapid7, left out, set aside)."""
    pair = _comparison(view, rows, reports, estate, indexes)
    if pair is None:
        return None
    board, rapid7, left_out = pair
    aside = 0
    if board > rapid7 and _disagrees(board, rapid7):
        held = _own_distribution_hosts(view, rows, reports, indexes)
        held |= _same_update(view, rows, reports, indexes, updates)
        held |= _rapid7_chrome_gap(view, rows, reports, indexes)
        held |= _scanned_before(view, rows, reports, indexes, published)
        aside = min(len(held), board - rapid7)
    return board, rapid7, left_out, aside


def _explained_row(cve, board, rapid7, aside, updates=None, chrome_gap=0, unscanned=0) -> dict:
    return {"cve_id": cve.cve_id, "product": cve.product, "board_hosts": board,
            "rapid7_hosts": rapid7, "own_distribution_hosts": aside,
            "same_update_as": sorted(_siblings(_view(cve), updates))[:3] or None,
            # Board-only hosts on early builds of the fixed Chrome major that
            # Rapid7's check does not catch (_rapid7_chrome_gap), and those
            # Rapid7 has not scanned since the CVE (_scanned_before).
            "rapid7_chrome_gap_hosts": chrome_gap or None,
            "scanned_before_published_hosts": unscanned or None}


def _disagrees(board: int, rapid7: int) -> bool:
    # A CVE the board shows on no host while Rapid7 reports it is a miss
    # however small: SQL Server's CVE-2019-1068 read 0 against 5. A count
    # that is a floor is no excuse either: "at least 2" beside Rapid7's 40 is
    # still 38 hosts the board does not show.
    wide = abs(board - rapid7) > max(MIN_GAP_HOSTS, MIN_GAP_SHARE * max(board, rapid7))
    return wide or (board == 0 and rapid7 > 0)


def _view(cve: Cve) -> CveView:
    return CveView(cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
                   fixed_versions=cve.fixed_versions or [], cvss_score=cve.cvss_score,
                   affected_ranges=cve.affected_ranges or [], redhat=getattr(cve, "redhat_record", None),
                   description=getattr(cve, "description", None))


def _review_row(cve, board, rapid7, left_out, rows, aside=0, chrome_gap=0, unscanned=0) -> dict:
    return {
        "cve_id": cve.cve_id, "product": cve.product,
        "board_hosts": board, "rapid7_hosts": rapid7,
        # Hosts of a browser Rapid7 has no report under, not counted above.
        "not_compared": ", ".join(left_out) or None,
        # Set aside: below their own distribution's fix (_own_distribution).
        "own_distribution_hosts": aside or None,
        "rapid7_chrome_gap_hosts": chrome_gap or None,
        "scanned_before_published_hosts": unscanned or None,
        "direction": ("board higher: possible false positives" if board - aside > rapid7
                      else "board lower: possible misses"),
        "count_is_a_floor": any((f.evidence or {}).get("count_is_a_floor") for f in rows),
        "states": sorted({f.confidence for f in rows}),
    }


def _beyond_kev(session, reports, estate, kev, indexes, updates=None) -> dict:
    """Every non-KEV CVE the board holds and Rapid7 reports, compared as the
    KEV ones are: about 12,000 CVEs in about a minute."""
    reported = {cid for (_h, cid) in reports.pairs}
    on_board: set[str] = set()
    findings: dict[str, list[Finding]] = defaultdict(list)
    for f in session.execute(select(Finding)).scalars():
        on_board.add(f.cve_id)
        if f.cve_id in reported and f.cve_id not in kev:
            findings[f.cve_id].append(f)
    compared = agree = explained = chrome_gap_cves = unscanned_cves = 0
    gaps = []
    products: dict[str, int] = defaultdict(int)
    for cve_id, rows in findings.items():
        cve = session.get(Cve, cve_id)
        if cve is None:
            continue
        view = _view(cve)
        pair = _compare(view, rows, reports, estate, indexes, updates, cve.published_at)
        if pair is None:
            continue
        compared += 1
        board, rapid7, left_out, aside = pair
        gap, unscanned = _aside_kinds(view, cve, rows, reports, indexes, aside)
        if not _disagrees(board - aside, rapid7):
            agree += 1
            explained += bool(aside)
            chrome_gap_cves += bool(gap)
            unscanned_cves += bool(unscanned)
            continue
        row = _review_row(cve, board, rapid7, left_out, rows, aside, gap, unscanned)
        products[row["product"]] += 1
        gaps.append(row)
    gaps.sort(key=lambda r: (-abs(r["board_hosts"] - r["rapid7_hosts"]), r["cve_id"]))
    listed, per = [], defaultdict(int)
    for row in gaps:
        if per[row["product"]] < BEYOND_PER_PRODUCT:
            per[row["product"]] += 1
            listed.append(row)
            if len(listed) >= BEYOND_EXAMPLES:
                break
    return {
        "compared": compared,
        "agreement_pct": round(100.0 * agree / compared, 1) if compared else None,
        "needs_review": len(gaps),
        "explained_by_own_distribution": explained,
        # Of those, the ones where Rapid7's Chrome check misses the early
        # builds of the fixed major (_rapid7_chrome_gap).
        "explained_by_rapid7_chrome_gap": chrome_gap_cves,
        # And the ones with hosts Rapid7 has not scanned since the CVE.
        "explained_by_scan_before_published": unscanned_cves,
        "by_product": sorted(products.items(), key=lambda kv: (-kv[1], kv[0]))[:10],
        "review": listed,
        "rapid7_cves_not_on_board": len(reported - on_board),
    }


def _recent(session: Session, pick) -> list:
    """One value from each of the last few good checks."""
    out = []
    for summary in session.execute(
            select(JobRun.summary).where(JobRun.job == JOB_NAME, JobRun.status == "ok")
            .order_by(JobRun.started_at.desc()).limit(BASELINE_CHECKS)).scalars():
        value = pick(summary) if isinstance(summary, dict) else None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out.append(value)
    return out


def _verdict_word(verdict) -> str:
    return {True: "affected", False: "not affected", None: "unknown"}[verdict]


_FEED_WORDS = {"verdicts": "per-host verdicts (reconcile)", "sweep": "console sweep"}


def run(session: Session, examples: int = 25) -> dict:
    from app.core import scanner_reports
    from app.jobs.eol_check import runtime_support

    # The most any of the last few good checks compared, not the last: a check
    # that lost half its data must not become the bar the next one meets.
    baseline = max(_recent(session, lambda s: s.get("kev_cves_compared")), default=None)
    beyond_baseline = max(_recent(session, lambda s: (s.get("beyond_kev") or {}).get("compared")),
                          default=None)
    agreement = sorted(_recent(session, lambda s: (s.get("beyond_kev") or {}).get("agreement_pct")))
    reports = scanner_reports.load(session)
    runtimes = runtime_support(session)
    indexes = _plane_indexes(session)
    estate = {_short_host(a.hostname) for idx in indexes.values() for a in idx._assets}
    updates = _same_updates(session, reports) if reports else None

    kev = {k.cve_id: k for k in session.execute(select(KevEntry)).scalars()}
    findings: dict[str, list[Finding]] = defaultdict(list)
    for f in session.execute(select(Finding).where(Finding.cve_id.in_(list(kev)))).scalars():
        findings[f.cve_id].append(f)

    # ------------------------------------------------ KEV findings vs Rapid7
    review, explained, agree, comparable, no_check = [], [], 0, 0, 0
    for cve_id, rows in findings.items():
        cve = session.get(Cve, cve_id)
        if cve is None:
            continue
        view = _view(cve)
        pair = (_compare(view, rows, reports, estate, indexes, updates, cve.published_at)
                if reports else None)
        if pair is None:
            no_check += 1
            continue
        comparable += 1
        board, rapid7, left_out, aside = pair
        gap, unscanned = _aside_kinds(view, cve, rows, reports, indexes, aside)
        if not _disagrees(board - aside, rapid7):
            agree += 1
            if aside:
                explained.append(_explained_row(cve, board, rapid7, aside, updates, gap, unscanned))
            continue
        review.append({**_review_row(cve, board, rapid7, left_out, rows, aside, gap, unscanned),
                       "kev": kev[cve_id].source})
    review.sort(key=lambda r: -abs(r["board_hosts"] - r["rapid7_hosts"]))
    explained.sort(key=lambda r: (-r["own_distribution_hosts"], r["cve_id"]))
    beyond = _beyond_kev(session, reports, estate, kev, indexes, updates) if reports else None

    # ------------------------------------------------ PHP, host by host
    php_cves = [c for c in (session.get(Cve, cid) for cid in findings) if c and _is_php_cve(c)]
    php_cycles = ((runtimes.cycles if runtimes else {}) or {}).get("php") or {}
    php_hosts: dict[str, dict] = {}
    contradictions = []
    for plane, idx in indexes.items():
        for a in idx._assets:
            php_vendor = vendor_key(a.vendor) == "php"
            if not (_PHP_RUNTIME.match(str(a.product or "").strip()) or php_vendor) or not a.version:
                continue
            key = _short_host(a.hostname)
            branch = _branch(a)
            row = php_hosts.setdefault(key, {
                "host": a.hostname, "plane": plane, "builds": set(), "branches": set(),
                "end_of_life": set(), "verdicts": {}, "rapid7": {}})
            source = _source(a)
            row["builds"].add(f"{a.product} {a.version} ({source})")
            if branch:
                row["branches"].add(branch)
                # A distribution's own PHP is supported as long as its release.
                if source in ("deb.sury.org", "third party", "PHP (upstream)") \
                        and is_eol(php_cycles.get(branch)) is True:
                    row["end_of_life"].add(f"PHP {branch}")
            for cve in php_cves:
                view = CveView(cve_id=cve.cve_id, vendor=cve.vendor, product=cve.product,
                               fixed_versions=cve.fixed_versions or [], cvss_score=cve.cvss_score,
                               affected_ranges=cve.affected_ranges or [], redhat=getattr(cve, "redhat_record", None),
                               description=getattr(cve, "description", None))
                verdict = _asset_verdict(a, view)
                rank = {True: 2, None: 1, False: 0}
                current = row["verdicts"].get(cve.cve_id)
                if current is None or rank[verdict] > rank[current]:
                    row["verdicts"][cve.cve_id] = verdict
                if reports is not None:
                    row["rapid7"][cve.cve_id] = reports.reported(a.hostname, view)
    php_rows = []
    for key, row in sorted(php_hosts.items()):
        verdicts = {}
        for cve_id, verdict in row["verdicts"].items():
            word = _verdict_word(verdict)
            if verdict is None and row["end_of_life"]:
                word = "unsupported release"
            if verdict is False and row["rapid7"].get(cve_id):
                contradictions.append({"host": row["host"], "cve_id": cve_id,
                                       "board": "not affected", "rapid7": "reports it"})
            verdicts[cve_id] = word
        php_rows.append({
            "host": row["host"], "plane": row["plane"],
            "builds": sorted(row["builds"])[:4], "branches": sorted(row["branches"]),
            "end_of_life": sorted(row["end_of_life"]),
            "verdicts": verdicts,
            "rapid7_reports": sorted(c for c, hit in row["rapid7"].items() if hit),
        })

    # ------------------------------------------------ invariants
    cutoff = date.today() - timedelta(days=STALE_RECORD_DAYS)
    stale_records = sorted(
        cid for cid in findings
        if (c := session.get(Cve, cid)) is not None and (c.origin or "") not in ("nvd", "msrc")
        and kev[cid].date_added and kev[cid].date_added < cutoff)
    spellings: dict[str, set] = defaultdict(set)
    for idx in indexes.values():
        for a in idx._assets:
            spellings[_short_host(a.hostname)].add(a.hostname)
    two_spellings = sum(1 for names in spellings.values() if len(names) > 1)

    # KEV CVEs Rapid7 reports on our hosts that the board holds no finding
    # for: never judged, so never compared above, and nothing said so. Such
    # CVEs (CVE-2019-0232, Tomcat, on 84 hosts, for one) have no record,
    # which collect now fetches first (_kev_records_to_refresh).
    unheld: dict[str, set] = defaultdict(set)
    for (host, cid), ps in (reports.pairs.items() if reports else ()):
        if ps and cid in kev and cid not in findings and _short_host(host) in estate:
            unheld[cid].add(_short_host(host))
    unheld_rows = sorted(({"cve_id": c, "rapid7_hosts": len(h),
                           "has_record": session.get(Cve, c) is not None}
                          for c, h in unheld.items()),
                         key=lambda r: (-r["rapid7_hosts"], r["cve_id"]))

    # The stale-record count is background, not a warning: many KEV CVEs never
    # get an NVD record that names anything this estate runs.
    red, amber = [], []
    if reports is None:
        red.append(f"no Rapid7 data from the last {scanner_reports.MAX_AGE_HOURS} hours: "
                   "nothing was compared")
    else:
        missing = [_FEED_WORDS[k] for k in _FEED_WORDS if k not in reports.feeds]
        if missing:
            amber.append(f"Rapid7's {', '.join(missing)} older than "
                         f"{scanner_reports.MAX_AGE_HOURS} hours: compared with the rest only")
    if reports is not None and baseline and comparable < MIN_COMPARED_SHARE * baseline:
        red.append(f"compared {comparable} KEV CVEs with Rapid7, against {baseline} "
                   "in recent checks: data is missing")
    if beyond and beyond_baseline and beyond["compared"] < MIN_COMPARED_SHARE * beyond_baseline:
        red.append(f"compared {beyond['compared']} other CVEs with Rapid7, against "
                   f"{beyond_baseline} in recent checks: data is missing")
    elif beyond and agreement and beyond["agreement_pct"] is not None:
        usual = agreement[len(agreement) // 2]
        if beyond["agreement_pct"] < usual - AGREEMENT_DROP_POINTS:
            amber.append(f"agreement with Rapid7 outside KEV fell to {beyond['agreement_pct']}% "
                         f"from a usual {usual}%")
    if contradictions:
        red.append(f"{len(contradictions)} PHP host(s) cleared that Rapid7 reports")
    if review:
        amber.append(f"{len(review)} KEV comparison(s) disagree with Rapid7")
    if unheld_rows:
        amber.append(f"{len(unheld_rows)} KEV CVE(s) Rapid7 reports are not on the board")
    attention = "red" if red else "amber" if amber else "green"
    return {
        "attention": attention,
        "attention_reasons": red + amber,
        "baseline_compared": baseline,
        "kev_cves_compared": comparable,
        "kev_cves_without_a_rapid7_report": no_check,
        "agreement_pct": round(100.0 * agree / comparable, 1) if comparable else None,
        "needs_review": len(review),
        "review": review[:examples],
        "explained": explained[:examples],
        "kev_not_on_board": len(unheld_rows),
        "kev_not_on_board_examples": unheld_rows[:examples],
        "beyond_kev": beyond,
        "php": {"cves": sorted(c.cve_id for c in php_cves), "hosts": php_rows,
                "contradictions": contradictions},
        "invariants": {
            "kev_records_not_from_nvd_after_14_days": len(stale_records),
            "kev_records_not_from_nvd_examples": stale_records[:10],
            "machines_under_two_spellings": two_spellings,
        },
        "rapid7_as_of": reports.as_of_text if reports else None,
        # A few KEV exposure numbers, kept daily with the check so the Reports
        # page can draw their trend (app/routes/report.py).
        "kev_exposure": _kev_snapshot(session),
    }


def _kev_snapshot(session: Session) -> dict | None:
    from app.routes.report import kev_snapshot   # a route module: imported late

    try:
        return kev_snapshot(session)
    except Exception:  # noqa: BLE001 -- a missing trend point, never a failed check
        log.warning("accuracy check: KEV snapshot for the Reports trend failed", exc_info=True)
        return None


def run_and_store(session: Session, trigger: str = "manual") -> dict:
    from app.jobs.reconcile import _json_safe, _utcnow

    record = JobRun(job=JOB_NAME, trigger=trigger, started_at=_utcnow(), status="running")
    session.add(record)
    session.commit()
    try:
        report = run(session)
        record.status = "ok"
    except Exception as exc:
        log.exception("accuracy check failed")
        record.status = "error"
        record.error = str(exc)[:300]
        report = {"error": str(exc)[:300]}
    finally:
        record.finished_at = _utcnow()
        record.summary = _json_safe(report)
        session.commit()
    return report


if __name__ == "__main__":  # python -m app.jobs.accuracy_check
    from app.db import init_db, session_scope

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()
    with session_scope() as s:
        out = run_and_store(s)
    print(f"attention: {out.get('attention')} | {out.get('needs_review')} to review | "
          f"{out.get('agreement_pct')}% of {out.get('kev_cves_compared')} KEV CVEs agree with Rapid7")
    for r in out.get("review", [])[:15]:
        print(f"   {r['cve_id']:18} board {r['board_hosts']:5} Rapid7 {r['rapid7_hosts']:5}  {r['direction']}")
    for c in (out.get("php") or {}).get("contradictions", []):
        print(f"   PHP CONTRADICTION {c}")
