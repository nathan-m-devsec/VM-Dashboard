"""Version comparison.

Deliberately conservative: if we cannot parse a version confidently we return
None rather than guessing. A guess here would manufacture a VULNERABLE or a
CONFIRMED_ABSENT out of nothing, and both are lies the wall exists to prevent.
"""
from __future__ import annotations

import re

# 1.2.3 | 22.1.5 | 9.2 | 5.14.0-427.42.1.el9_4 | 2.4.58-1ubuntu1 | v1.28.4
#
# ONLY a leading "v" is stripped. Stripping arbitrary letters turns "SP3"
# (Service Pack 3) into version 3, which then compares below SQL Server's
# 13.0.6441.1 and marks the host vulnerable on the strength of a string that
# was never a version number. A label we cannot parse must be undecidable,
# not optimistically converted into a number.
_LEAD = re.compile(r"^[vV]?(?=\d)")
_SPLIT = re.compile(r"[.\-+~_ ]")
_MAX_PARTS = 6


def parse(version: str | None) -> tuple[int, ...] | None:
    """Return a comparable numeric tuple, or None if nothing usable is present.

    Reads leading numeric segments and stops at the first segment that is not
    purely numeric, which is where the distro/build suffix begins. RPM release
    numbers matter - 5.14.0-427.42.1 must sort above 5.14.0-427.13.1 - so the
    release is kept rather than cut at the first dash.
    """
    if not version:
        return None
    v = _LEAD.sub("", str(version).strip())
    if not v:
        return None
    parts: list[int] = []
    for segment in _SPLIT.split(v):
        if not segment.isdigit():
            break
        parts.append(int(segment))
        if len(parts) == _MAX_PARTS:
            break
    return tuple(parts) or None


def _pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def compare(left: str | None, right: str | None) -> int | None:
    """-1 / 0 / 1, or None when either side is unparseable."""
    lv, rv = parse(left), parse(right)
    if lv is None or rv is None:
        return None
    lv, rv = _pad(lv, rv)
    return (lv > rv) - (lv < rv)


def same_release_line(installed: str, fixed: str, depth: int = 2) -> bool:
    """True when two versions share a major.minor line.

    Vendors publish one fixed version per supported branch. Comparing an
    installed 8.x against a fixed 9.x would mark every 8.x host vulnerable,
    so a fixed version only speaks for its own branch.
    """
    iv, fv = parse(installed), parse(fixed)
    if iv is None or fv is None:
        return False
    return iv[:depth] == fv[:depth]


def is_below_fixed(installed: str | None, fixed_versions: list[str] | None) -> bool | None:
    """Is `installed` below the fixed release for its own branch?

    Returns True (vulnerable), False (at or above fixed), or None (undecidable
    - either version is unparseable, or no fixed version covers this branch).
    """
    if not installed or not fixed_versions:
        return None
    if parse(installed) is None:
        return None

    branch_matches = [f for f in fixed_versions if same_release_line(installed, f)]
    candidates = branch_matches or list(fixed_versions)

    comparisons = [compare(installed, f) for f in candidates]
    comparisons = [c for c in comparisons if c is not None]
    if not comparisons:
        return None

    if branch_matches:
        # Same branch: below any fix for this branch means vulnerable.
        return any(c < 0 for c in comparisons)

    # NO fixed version covers this release line, so the advisory says nothing
    # about it and we must not infer.
    #
    # This used to return True when the install was below every published fix.
    # That looks reasonable and is wrong: Struts 1.x sits below fixes for 6.x
    # and 7.x, but those CVEs do not affect Struts 1 at all - it is a different,
    # long-unsupported branch the advisory never mentions. "Older than every
    # fix" is not evidence of being vulnerable; it is usually evidence of being
    # on a branch the vendor stopped publishing fixes for.
    #
    # An old unsupported branch may well be riskier, but that is a different
    # claim from "this CVE affects it", and this function only answers the
    # second. Undecidable is the honest answer.
    return None


# ---------------------------------------------------------------- affected ranges


def _within(installed: str, rng: dict) -> bool | None:
    """Does `installed` fall inside one NVD cpeMatch range? None if undecidable."""
    checks = (
        ("start_including", lambda c: c >= 0),
        ("start_excluding", lambda c: c > 0),
        ("end_including", lambda c: c <= 0),
        ("end_excluding", lambda c: c < 0),
    )
    applied = False
    for key, ok in checks:
        bound = rng.get(key)
        if not bound:
            continue
        cmp = compare(installed, bound)
        if cmp is None:
            return None  # a bound we cannot parse decides nothing
        applied = True
        if not ok(cmp):
            return False
    return True if applied else None


def differs_only_by_update(a: str, b: str) -> bool:
    """Same version except the final component: 1.8.0.431 vs 1.8.0.491.

    Deliberately NOT same_release_line, which asks whether two versions share a
    major.minor branch and is what a published fix is scoped to. This asks the
    narrower question of whether two builds differ only in their update level.
    """
    ca, cb = a.split("."), b.split(".")
    return len(ca) > 1 and len(ca) == len(cb) and ca[:-1] == cb[:-1] and ca[-1] != cb[-1]


def _drop_trailing_zeros(components: tuple) -> tuple:
    """(2023, 0) -> (2023,). "2023.0" and "2023" are the same release line."""
    out = list(components)
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return tuple(out)


def release_and_update(version: str | None) -> tuple[tuple, int] | None:
    """Split a build into its release line and update level.

    ColdFusion "2023.0.05" is release 2023, update 5. Java "1.8.0.431" is
    release 1.8, update 431. Both vendors put the update in the CPE update
    field, so the estate's spelling and the advisory's only line up once the
    two halves are compared separately.
    """
    parts = parse(version) if version else None
    if not parts or len(parts) < 2:
        return None
    return _drop_trailing_zeros(parts[:-1]), parts[-1]


# CPE names that cover MORE THAN ONE PRODUCT, so a bare wildcard on them does
# not say what it appears to say.
#
# "microsoft:edge" is two browsers. EdgeHTML Edge shipped as a Windows
# component from 2015 until its removal in 2021, versions 20-44. Chromium Edge
# is a different browser on a different engine, versions 79 onward. NVD files
# both under the same name, so `edge:*` - "every version of Edge" - means every
# version of WHICHEVER, and nothing in the record says which.
#
# It is not guessable. The date does not separate them: 2020-05-21 shipped
# CVE-2020-1037 "Microsoft Edge (HTML-based)" and CVE-2020-1195 "Microsoft Edge
# (Chromium-based)" on the same Patch Tuesday. Nor does the description: four of
# the ten wildcard Edge advisories carry no engine tag at all.
#
# So the honest answer is that we do not know, and this board's rule is that
# "no information" must never become an assertion in either direction. Nine
# such advisories were marking ~750 hosts vulnerable each, one of them the
# KEV-flagged P1 at the top of the action queue.
#
# DELIBERATELY NOT a general retreat from wildcards. 126,045 verdicts across
# 484 CVEs rest on `product:*` answering True, and they are right to: a name
# like windows_server_2016 pins the identity IN THE PRODUCT NAME, so "every
# version" of it is unambiguous. Only names that do not pin it belong here.
AMBIGUOUS_WILDCARD_PRODUCTS = {"edge"}


# Products whose advisories name the LAST AFFECTED BUILD on each SERVICING
# BRANCH rather than enumerating the affected set - the Oracle convention,
# one level of the version deeper.
#
# SQL Server ships two parallel branches per release and patches them
# independently: GDR (15.0.2xxx) and CU (15.0.4xxx) for 2019, 1xxx and 4xxx for
# 2022. An advisory names one build per branch, so CVE-2024-20701 carries
# 15.0.2116.2 AND 15.0.4382.1. Exact-matching those called a host on
# 15.0.4375.4 - seven builds below the fix on its own branch - not affected,
# and did it 95 times, the single largest group of misses on the board.
#
# The branch must be part of the LINE, not of the number being compared.
# Collapsing both branches to "15.0" and taking the newest named build would
# judge 15.0.2180.2 - a GDR build correctly patched past 2116.2 - against the
# CU build 4382.1 and call 83 hosts vulnerable that are not. That trade is not
# available: the board has never once over-called.
SERVICING_BRANCH_PREFIXES = ("sql server",)


def servicing_branch(version: str | None) -> tuple[tuple, tuple] | None:
    """(line, build) where the line carries the branch, or None.

    15.0.4382.1 -> ((15, 0, 4), (4382, 1)).  The thousands digit of the build
    number IS the servicing branch, which is why it belongs in the line.
    """
    parts = parse(version)
    if not parts or len(parts) < 4:
        return None
    return (parts[0], parts[1], parts[2] // 1000), tuple(parts[2:])


BOUNDS = ("start_including", "start_excluding", "end_including", "end_excluding")


def in_affected_range(
    installed: str | None,
    ranges: list[dict] | None,
    product_match: "callable | None" = None,
) -> bool | None:
    """Is `installed` covered by the published affected set?

    Many advisories publish no fixed version but do enumerate what is affected -
    either as bounded ranges or as an explicit list of vulnerable builds. Both
    are decidable evidence, and throwing them away turns answerable findings
    into unknowns for no reason.

    Returns True (affected), False (published data covers this product and does
    not include this build), or None (undecidable - which stays an unknown).
    """
    if not installed or not ranges:
        return None

    # "Every version is affected" is decided before anything is parsed. Windows
    # ships channel names - 1607, 21H2, 24H2 - that are not version numbers at
    # all, and bailing on an unreadable build would throw away the one entry
    # that did not need reading.
    BOUNDS = ("start_including", "start_excluding", "end_including", "end_excluding")
    ambiguous_wildcard = False
    for rng in ranges:
        if product_match and not product_match(rng):
            continue
        version = rng.get("version")
        if (not version or version in ("*", "-")) and not any(rng.get(b) for b in BOUNDS):
            if (rng.get("product") or "").strip().lower() in AMBIGUOUS_WILDCARD_PRODUCTS:
                # "every version" of a name that covers two products. Noted,
                # never asserted - see AMBIGUOUS_WILDCARD_PRODUCTS.
                ambiguous_wildcard = True
                continue
            return True

    if parse(installed) is None:
        return None

    bounded: list[dict] = []
    exact: list[dict] = []
    update_lines: dict[tuple, set[int]] = {}
    update_qualified_ranges: list[dict] = []
    for rng in ranges:
        if product_match and not product_match(rng):
            continue
        if any(
            rng.get(k)
            for k in ("start_including", "start_excluding", "end_including", "end_excluding")
        ):
            bounded.append(rng)
            continue
        version = rng.get("version")
        if not version or version in ("*", "-"):
            # A CPE with a wildcard version and no bounds says EVERY version of
            # this product is affected. Skipping it read
            # windows_server_2016:*:* as no information, then decided an
            # installed 1607 was not in {20h2, 1909, 2004} and called 198
            # findings CONFIRMED_ABSENT - on an advisory that had said "all of
            # them". Recorded here and answered below.
            continue
        # Ranges that name a base release and an update level are compared on
        # those two parts rather than on the composed string.
        base = rng.get("base_version")
        level = rng.get("update_level")
        if base and level is not None:
            line = _drop_trailing_zeros(parse(base) or ())
            if line:
                update_lines.setdefault(line, set()).add(level)
                update_qualified_ranges.append(rng)
                continue
        exact.append(rng)

    if not bounded and not exact and not update_lines:
        return None

    # An ambiguous wildcard is carried as "we could not read this", so a run
    # that finds nothing else lands on None rather than on a clean negative.
    # No early return is needed: a wildcard range is skipped by the
    # classification loop below, so when it is the ONLY range, bounded, exact
    # and update_lines all come out empty and the guard above returns None.
    undecidable = ambiguous_wildcard

    # Oracle names the LAST affected build on each release line, not the whole
    # affected set: CVE-2021-2341 lists 1.7.0.301, 1.8.0.291, 11.0.11, 16.0.1 -
    # one per line, each the newest release at the time, and each fixed in the
    # NEXT quarterly update. So on a matching line, at or below the named build
    # is affected and above it is not. Exact-matching those instead reported
    # 11.0.10 as untouched by a CVE that names 11.0.11.
    # Built from EVERY Oracle entry, whether or not the CPE carried an update
    # field. 1.8.0+update491 and a bare 11.0.11 are the same convention wearing
    # different clothes, and letting them take different code paths made
    # 1.8.0.431 undecidable while 11.0.10 was decided.
    oracle_lines: dict[tuple, int] = {}
    for rng in [*exact, *update_qualified_ranges]:
        if (rng.get("vendor") or "").strip().lower() != "oracle":
            continue
        split = release_and_update(rng.get("version"))
        if split:
            line, level = split
            oracle_lines[line] = max(oracle_lines.get(line, level), level)

    split = release_and_update(installed)
    if split and oracle_lines:
        line, level = split
        newest_affected = oracle_lines.get(line)
        if newest_affected is not None:
            return level <= newest_affected

    # Same convention as Oracle above, at the branch level - see
    # SERVICING_BRANCH_PREFIXES. Scoped to products that are known to publish
    # this way, because for a vendor that enumerates (Adobe) an exact version
    # means exactly that version and nothing below it.
    branches: dict[tuple, tuple] = {}
    for rng in exact:
        product = str(rng.get("product") or "").strip().lower()
        if not product.startswith(SERVICING_BRANCH_PREFIXES):
            continue
        named = servicing_branch(rng.get("version"))
        if named:
            line, build = named
            branches[line] = max(branches.get(line, build), build)

    mine = servicing_branch(installed)
    if mine and branches:
        line, build = mine
        newest_affected = branches.get(line)
        if newest_affected is not None:
            return build <= newest_affected
        # A branch this advisory never names. RTM predates every fix, so it
        # cannot be ruled out - an unknown, never a clean negative.
        undecidable = True

    # Release line + update level. How many updates the advisory names on a
    # line decides what silence means: Adobe enumerates every affected
    # ColdFusion update, so a build that is not listed is genuinely not
    # affected. Oracle names only the last affected Java update, so a lower one
    # is not ruled out and stays undecidable.
    split = release_and_update(installed)
    if split and update_lines:
        line, level = split
        listed = update_lines.get(line)
        if listed is not None:
            if level in listed:
                return True
            if len(listed) == 1:
                undecidable = True
        elif any(len(named) < len(line) and line[:len(named)] == named
                 for named in update_lines):
            # The advisory names a SHORTER release line than the build carries.
            #
            # `cpe:2.3:a:microsoft:internet_explorer:11` reduces to the line
            # (11,) - the product, with no build in it at all. The estate
            # records the same browser as 11.1882.26100.0, because what Rapid7
            # reports for IE is the Windows servicing build, which reduces to
            # (11, 1882, 26100). The lookup misses, and the miss was silently
            # read as "not in the affected set".
            #
            # It is not. The advisory said "Internet Explorer 11 is affected"
            # and said nothing whatsoever about build 11.1882.26100.0. Whether
            # that build carries the fix is exactly what a cumulative update
            # decides and a CPE version does not record. So: undecidable.
            #
            # 133 hosts running an affected IE 11 were listed as NOT AFFECTED
            # on CVE-2016-3351 - a KEV-flagged P1 - because 11.1882.26100.0 is
            # not equal to 11.
            #
            # Undecidable rather than affected, deliberately. A bare release
            # line does not assert that every build inside it is unpatched, and
            # answering True would trade a false negative for a false positive.
            undecidable = True

    for rng in bounded:
        verdict = _within(installed, rng)
        if verdict is True:
            return True
        if verdict is None:
            undecidable = True

    for rng in exact:
        version = rng["version"]
        cmp = compare(installed, version)
        if cmp is None:
            undecidable = True
        elif cmp == 0:
            return True
        elif rng.get("listed_from") and compare(installed, rng["listed_from"]) == -1:
            # Older than every release the vendor listed. Cisco enumerates only
            # the releases it still supports, so this one was never assessed:
            # undecided, not cleared (app/collectors/psirt_rss._cisco_affected).
            undecidable = True
        elif rng.get("update_qualified") and differs_only_by_update(installed, version):
            # The vendor named the affected build in the CPE update field
            # (Oracle Java: 1.8.0 update491). That names the LAST affected
            # release rather than enumerating the affected set, so a different
            # update on the same line is genuinely undecidable - not a
            # negative. Saying CONFIRMED_ABSENT here would be claiming the
            # advisory ruled this build out, which it never did.
            undecidable = True

    # Nothing matched. That is a real negative only if everything we looked at
    # was decidable; otherwise we genuinely do not know.
    return None if undecidable else False


def names_the_release_line(installed: str | None, version: str | None) -> bool:
    """Does the advisory name a release LINE the installed build sits inside?

    `cpe:2.3:a:microsoft:internet_explorer:11` names Internet Explorer 11 - the
    product - and carries no build at all. The estate records the same browser
    as 11.1882.26100.0, because what Rapid7 reports for IE is the Windows
    servicing build. Those are two different numbering schemes, and comparing
    them numerically says 11.1882.26100.0 > 11, which is true and useless.

    Only a STRICT prefix on component boundaries counts, so this is a narrow
    claim: the range names fewer components than the build, and every one of
    them matches. "11" sits inside 11.1882.26100.0; "11.0" does not.
    """
    i, v = parse(installed), parse(version)
    if not i or not v or len(v) >= len(i):
        return False
    return i[:len(v)] == v


def chromium_major(version: str | None) -> int | None:
    """The Chromium major a build tracks: 152.0.4191.62 -> 152."""
    parts = parse(version) if version else None
    return parts[0] if parts else None


def chromium_family_verdict(
    installed: str | None,
    fixed_versions: list[str] | None,
    affected_ranges: list[dict] | None = None,
) -> bool | None:
    """Judge a sibling browser against a Chrome-numbered advisory.

    Chrome, Edge and Brave share the engine but not the build numbers: the same
    Chromium 152 is Chrome 152.0.7977.65, Edge 152.0.4191.62 and Brave
    152.1.94.117. Only the MAJOR is comparable, so this deliberately answers on
    the major alone:

      below the fixed major  -> affected
      above it               -> not affected
      the same major         -> undecidable, because whether that build is
                                before or after the fix is not knowable from
                                a major, and guessing either way would be
                                inventing evidence

    Returns None whenever the advisory publishes no usable major at all.
    """
    installed_major = chromium_major(installed)
    if installed_major is None:
        return None

    majors = {m for m in (chromium_major(v) for v in (fixed_versions or [])) if m}
    for rng in affected_ranges or []:
        for key in ("end_excluding", "end_including"):
            major = chromium_major(rng.get(key))
            if major:
                majors.add(major)
    if not majors:
        return None

    if installed_major < min(majors):
        return True
    if installed_major > max(majors):
        return False
    return None


# ---------------------------------------------------------------- Debian

# Debian and Ubuntu do not version like anyone else, and parse() cannot read
# them: "1:0.5.0-1ubuntu22.04.1" stops at "1ubuntu22", so an installed build
# and its fix both collapse to (1, 0, 5, 0) and every Ubuntu verdict came out
# undecidable. The rules below are dpkg's own (deb-version(7)):
#
#   [epoch:]upstream[-revision]
#
#   * epoch compares numerically and defaults to 0
#   * within a part, alternating runs of non-digits and digits are compared -
#     non-digits by a modified ASCII order, digits numerically
#   * "~" sorts BEFORE everything including the empty string, which is what
#     makes 1.0~rc1 older than 1.0
#   * a letter sorts before any non-letter, so 1.0a is older than 1.0+

_DEB_HINT = re.compile(r"(?:^\d+:)|ubuntu|[+~]|deb\d|dfsg", re.I)


# ---------------------------------------------------------------- rpm
#
# RPM releases carry ordering information AFTER the distribution tag, and
# `parse` cannot see it: it stops at the first non-numeric segment, which is
# the tag itself. Amazon writes a rebuild counter there -
# "1.amzn2023.0.12" against "1.amzn2023.0.13" - so the two builds were
# indistinguishable, and a host one rebuild behind the fix read as patched.
#
# That was a documented limit in rpm.ranges() rather than an unknown, judged as
# "rebuilds rarely carry a security fix alone". Measured against the console it
# was 69 host/CVE pairs - 15% of every miss on the board - and all of them in
# the dangerous direction: a false "not affected".
#
# So RPM builds get rpmvercmp, the same way Debian builds got dpkg ordering.
# The two algorithms are close but not identical: rpm has no epoch here (the
# NVR parser strips it), numeric runs always beat alphabetic ones, and "~"
# sorts before everything including the empty string.


def _rpm_runs(value: str, i: int) -> tuple[int, int, bool]:
    """The next alphanumeric run in `value` from `i`: (start, end, is_digit)."""
    while i < len(value) and not (value[i].isalnum() or value[i] == "~"):
        i += 1
    if i >= len(value) or value[i] == "~":
        return i, i, False
    start = i
    digit = value[i].isdigit()
    while i < len(value) and (value[i].isdigit() if digit else value[i].isalpha()):
        i += 1
    return start, i, digit


def rpm_compare(left: str | None, right: str | None) -> int:
    """rpmvercmp ordering: -1, 0 or 1.

    Separators are skipped, digit runs compare numerically with leading zeros
    ignored, letter runs compare as text, a digit run beats a letter run, and
    "~" sorts before everything - so 1.0~rc1 is older than 1.0.
    """
    a, b = str(left or ""), str(right or "")
    if a == b:
        return 0
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        while ia < len(a) and not (a[ia].isalnum() or a[ia] == "~"):
            ia += 1
        while ib < len(b) and not (b[ib].isalnum() or b[ib] == "~"):
            ib += 1

        at, bt = ia < len(a) and a[ia] == "~", ib < len(b) and b[ib] == "~"
        if at or bt:
            if at != bt:
                return -1 if at else 1
            ia += 1
            ib += 1
            continue

        if ia >= len(a) or ib >= len(b):
            break

        sa, ea, da = _rpm_runs(a, ia)
        sb, eb, db = _rpm_runs(b, ib)
        if da != db:
            # A numeric run is newer than an alphabetic one.
            return 1 if da else -1
        ra, rb = a[sa:ea], b[sb:eb]
        if da:
            ra, rb = ra.lstrip("0") or "0", rb.lstrip("0") or "0"
            if len(ra) != len(rb):
                return 1 if len(ra) > len(rb) else -1
        if ra != rb:
            return 1 if ra > rb else -1
        ia, ib = ea, eb

    if ia >= len(a) and ib >= len(b):
        return 0
    # Whichever still has segments left is the newer build.
    return 1 if ia < len(a) else -1


_RPM_EPOCH = re.compile(r"^(\d+):(.+)$")


def _rpm_epoch(value: str) -> tuple[int | None, str]:
    m = _RPM_EPOCH.match(str(value).strip())
    return (int(m.group(1)), m.group(2)) if m else (None, str(value).strip())


def rpm_evr_compare(installed: str, fix: str) -> int:
    """rpm_compare with the EPOCH handled as rpm handles it - and as the
    advisories leave it out.

    The inventory reports a package's epoch ("2:1.43.1-4.el9_8"); the fixed
    builds the advisories publish do not ("1.43.3-2.el9_8"). Compared as one
    string the epoch is just the first number, so "2:1.43.1" beat "1.43.3" and
    every package that carries an epoch read PATCHED whatever its build:
    buildah, libpcap (14:), bind (32:), rhc (1:) on RHEL, Rocky and Amazon
    Linux hosts Rapid7 was reporting as vulnerable. An epoch is
    only compared when both sides state one; otherwise the builds are.
    """
    ie, irest = _rpm_epoch(installed)
    fe, frest = _rpm_epoch(fix)
    if ie is not None and fe is not None and ie != fe:
        return -1 if ie < fe else 1
    return rpm_compare(irest, frest)


def rpm_below_fixed(installed: str | None, fixed_versions) -> bool | None:
    """True when the installed RPM build is older than a published fix.

    None when nothing comparable was published - never a guess.
    """
    if not installed or not fixed_versions:
        return None
    try:
        return any(rpm_evr_compare(installed, fix) < 0 for fix in fixed_versions if fix)
    except (TypeError, ValueError):
        return None


def looks_debian(value: str | None) -> bool:
    """Is this a Debian-style version rather than a plain dotted one?"""
    return bool(value) and _DEB_HINT.search(value) is not None


def _deb_order(char: str) -> int:
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    return ord(char) + 256


def _deb_cmp_part(a: str, b: str) -> int:
    """Compare one upstream or revision part by dpkg's rules."""
    i = j = 0
    while i < len(a) or j < len(b):
        # Non-digit run.
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _deb_order(a[i]) if i < len(a) else 0
            bc = _deb_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        # Digit run, leading zeros ignored.
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first_diff = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1                      # a has a longer number, so a is newer
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _deb_split(value: str) -> tuple[int, str, str]:
    epoch, _, rest = value.strip().partition(":")
    if not epoch.isdigit():
        epoch, rest = "0", value.strip()
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def debian_compare(a: str, b: str) -> int:
    """-1 / 0 / 1, by dpkg's version ordering."""
    ae, au, ar = _deb_split(a)
    be, bu, br = _deb_split(b)
    if ae != be:
        return -1 if ae < be else 1
    upstream = _deb_cmp_part(au, bu)
    if upstream:
        return upstream
    return _deb_cmp_part(ar, br)


def debian_below_fixed(installed: str | None, fixed_versions) -> bool | None:
    """True when the installed build is older than a published fix.

    None when nothing comparable was published - never a guess.
    """
    if not installed or not fixed_versions:
        return None
    try:
        return any(debian_compare(installed, fix) < 0 for fix in fixed_versions if fix)
    except (TypeError, ValueError):
        return None
