"""The Sweeps page's Solutions view: findings grouped by the fix that closes them.

A Patch Tuesday cycle reads as thousands of findings, but it is a few dozen
jobs: "install October's cumulative update for Windows 11 25H2", "update Edge",
"update the kernel packages on the Rocky hosts". Rapid7 already says which fix
closes each finding (the Fix resolution step, `rapid7_solutions_eu`); this turns
"finding x host" into "fix x host".

The work is in choosing the RIGHT fix per host, because Rapid7 lists every
variant against the finding, not the one a given machine needs:

  - a Windows CVE carries the cumulative update of every edition it affects -
    up to six. A host gets its own edition's and release's, read from the
    inventory's OS ("Microsoft Windows 11 25H2"; the console's asset list says
    only "Windows 11"), and the NEWEST one listed for that edition, because a
    cumulative update supersedes the earlier ones;
  - a .NET Framework finding lists one KB per framework version on the same
    edition; the host's installed 4.x decides which;
  - a Linux CVE carries one upgrade per package (kernel, kernel-core, bpftool...);
    patching that is one job per distribution;
  - an application lists one fix per branch (Tomcat 8.5 / 9.0 / 10.1, SQL Server
    2019 / 2022, Office 365 / 2016 / Online Server). The host's installed
    software decides the branch. Picking the first one alphabetically sent 195
    Tomcat 8.5 and 9.0 hosts to "upgrade Tomcat 10.1";
  - what the inventory cannot settle (.NET Runtime 8 / 9 / 10, which it does not
    record) is grouped as "one of these, depending on the installed version"
    and counted, never guessed.

Host counts are a floor where the sweep capped a finding's device list (it keeps
1,000 per finding): only a stored device has a name to assign a fix to.
"""
from __future__ import annotations

import re
from collections import defaultdict

from app.core.hostnames import short_host
from app.core.software_hostkind import host_kind
from app.core.versions import parse

# ---------------------------------------------------------------- Windows editions

_WIN_ROLLUP = re.compile(
    r"^microsoft-(?:windows|dot_net_framework)-(windows(?:_server)?_[0-9a-z]+(?:_r2)?)"
    r"(?:-([0-9]{4}|[0-9]{2}h[0-9]|sp[0-9]))?(?:-|$)")
_WIN_OS = re.compile(r"windows\s+(server\s+)?(\d{1,4})(\s+r2)?", re.I)
_WIN_REL = re.compile(r"\b(\d{2}h\d|\d{4}|sp\d)\b", re.I)
_KB = re.compile(r"kb(\d+)", re.I)
_CU_MONTH = re.compile(r"^(\d{4}-\d{2})\s+cumulative update", re.I)


def windows_edition(os_release: str | None) -> tuple[str, str | None] | None:
    """("windows_11", "25h2") from "Microsoft Windows 11 25H2";
    ("windows_server_2019", "1809") from "... Server 2019 Standard Edition 1809"."""
    text = " ".join(str(os_release or "").lower().split())
    m = _WIN_OS.search(text)
    if not m:
        return None
    sku = "windows_" + ("server_" if m.group(1) else "") + m.group(2) + ("_r2" if m.group(3) else "")
    rel = _WIN_REL.search(text[m.end():])
    return sku, (rel.group(1).lower() if rel else None)


def rollup_edition(rollup_id: str) -> tuple[str, str | None] | None:
    """The Windows edition a cumulative-update (or .NET) rollup is for."""
    m = _WIN_ROLLUP.match(rollup_id or "")
    return (m.group(1), m.group(2)) if m else None


def _is_cu(rollup_id: str) -> bool:
    return rollup_id.startswith("microsoft-windows-windows") and rollup_edition(rollup_id) is not None


def _edition_label(edition: tuple[str, str | None]) -> str:
    """"Windows Server 2019 1809" from ("windows_server_2019", "1809")."""
    sku, rel = edition
    words = sku.replace("_r2", " R2").split("_")
    name = " ".join(w.capitalize() if not w[:1].isdigit() else w for w in words)
    return f"{name} {rel.upper() if rel and 'h' in rel else rel}" if rel else name


def _edition_fits(rollup: tuple[str, str | None], host: tuple[str, str | None]) -> bool:
    if rollup[0] != host[0]:
        return False
    # A rollup that names no release (Server 2012 R2) is for every release of
    # the edition; one that does must match the host's.
    return rollup[1] is None or host[1] is None or rollup[1] == host[1]


def newest_cumulative_updates(rollups: dict) -> dict[tuple, str]:
    """(sku, release) -> the newest cumulative update Rapid7 lists for it.

    A cumulative update carries every earlier one, so a host still missing
    January's is closed by October's: listing both as jobs sent the same three
    Server 2025 hosts to four updates."""
    best: dict[tuple, tuple] = {}
    for rid, r in (rollups or {}).items():
        if not _is_cu(rid):
            continue
        summary = str((r or {}).get("summary") or "")
        month = _CU_MONTH.match(summary)
        if not month:
            continue
        kb = _KB.search(rid)
        rank = (month.group(1), int(kb.group(1)) if kb else 0)
        ed = rollup_edition(rid)
        if ed not in best or rank > best[ed][0]:
            best[ed] = (rank, rid)
    return {ed: rid for ed, (_, rid) in best.items()}


# ---------------------------------------------------------------- Linux distributions

DISTROS = {
    "rocky": "Rocky Linux", "redhat": "Red Hat Enterprise Linux", "ubuntu": "Ubuntu",
    "ubuntu-pro": "Ubuntu Pro", "amazon-linux-2023": "Amazon Linux 2023",
    "amazon-linux-ami-2": "Amazon Linux 2",
}
_DISTRO_UPGRADE = re.compile(r"^(" + "|".join(sorted(map(re.escape, DISTROS), key=len,
                                                     reverse=True)) + r")-upgrade-(.+)$")


def distro_package(rollup_id: str) -> tuple[str, str] | None:
    """("rocky", "kernel-core") from "rocky-upgrade-kernel-core"."""
    m = _DISTRO_UPGRADE.match(rollup_id or "")
    return (m.group(1), m.group(2)) if m else None


# ---------------------------------------------------------------- application branches


def _has(products, test) -> bool:
    return any(test(name, str(version or "")) for name, version in products)


# Office 2019, 2021, 2024 and LTSC ship only as Click-to-Run.
_CLICK_TO_RUN = re.compile(r"^(office|word|excel|powerpoint|outlook|visio|project)"
                           r"( ltsc)? (2019|2021|2024)$|.* ltsc .*")

# Rollup id -> does this host run that branch, by the inventory's own product
# names ("Tomcat" 9.0.43, "SQL Server 2019", "Office 365", "Excel 2016").
_BRANCHES = (
    (re.compile(r"^apache-tomcat-(\d+)_(\d+)_x-upgrade-latest$"),
     lambda m, p: _has(p, lambda n, v: n == "tomcat" and v.startswith(f"{m[1]}.{m[2]}."))),
    (re.compile(r"^microsoft-sql_server_(\d{4})-"),
     lambda m, p: _has(p, lambda n, v: n == f"sql server {m[1]}")),
    (re.compile(r"^microsoft-visual_studio_(\d{4})-"),
     lambda m, p: _has(p, lambda n, v: n == f"visual studio {m[1]}")),
    (re.compile(r"^office-click-to-run-upgrade-latest$"),
     lambda m, p: _has(p, lambda n, v: n.endswith(" 365") or n == "microsoft 365"
                       or _CLICK_TO_RUN.match(n) is not None)),
    (re.compile(r"^microsoft-dot_net_(\d+)_(\d+)-upgrade-latest$"),
     lambda m, p: _has(p, lambda n, v: n == ".net" and v.startswith(f"{m[1]}.{m[2]}."))),
    (re.compile(r"^microsoft-asp_net_core_(\d+)_(\d+)-upgrade-latest$"),
     lambda m, p: _has(p, lambda n, v: n == "asp.net" and v.startswith(f"{m[1]}.{m[2]}."))),
    (re.compile(r"^microsoft-office_online_server-upgrade_latest$"),
     lambda m, p: _has(p, lambda n, v: "office online server" in n)),
    (re.compile(r"^microsoft-(office|word|excel|powerpoint|outlook|visio|project)_(\d{4})-upgrade_latest$"),
     lambda m, p: _has(p, lambda n, v: n == f"{m[1]} {m[2]}")),
    (re.compile(r"^mongodb-upgrade-(\d+)_(\d+)_\d+$"),
     lambda m, p: _has(p, lambda n, v: n == "mongodb" and v.startswith(f"{m[1]}.{m[2]}."))),
)
_LINE = re.compile(r"^(microsoft-(?:sql_server|visual_studio)_\d{4})-")
_OFFICE_YEAR = re.compile(r"^microsoft-(?:office|word|excel|powerpoint|outlook|visio|project)_(\d{4})-upgrade_latest$")
_BRANCHED = re.compile(r"\d+_\d+|_\d{4}-")


def branch_fit(rollup_id: str, products: list | None) -> bool | None:
    """True / False when the inventory says whether this host runs the rollup's
    branch; None when this rollup is not one we can judge, or the host is not
    in the inventory."""
    if not products:
        return None
    for pattern, test in _BRANCHES:
        m = pattern.match(rollup_id)
        if m:
            return bool(test(m, products))
    return None


def _line_of(rollup_id: str) -> str | None:
    """One product's rollups that are one job: SQL Server 2019's CU and GDR
    (update it in whichever servicing branch the host follows); Office 2016's
    suite and its apps (Excel 2016 is part of the Office 2016 update)."""
    m = _LINE.match(rollup_id)
    if m:
        return m.group(1)
    m = _OFFICE_YEAR.match(rollup_id)
    return f"microsoft-office_{m.group(1)}" if m else None


_NET_VERSIONS = re.compile(r"\d\.\d(?:\.\d)?")


def _dotnet_versions(summary: str) -> set[str]:
    """{"3.5", "4.8.1"} from "Apply update KB5127690 for Microsoft .NET Framework 3.5\\4.8.1"."""
    tail = summary.split(".NET Framework", 1)[-1]
    return set(_NET_VERSIONS.findall(tail.replace("\\", " ")))


# ---------------------------------------------------------------- one finding, one host


def fix_for_host(rollup_ids: list[str], host: dict | None = None, *, rollups: dict | None = None,
                 newest_cu: dict | None = None) -> str:
    """The solution key this host needs for a finding with these rollups.

    `host`: {"edition": windows_edition(), "products": [(name, version)],
    "dotnet": "4.8.1"}, all optional. Keys: a rollup id; "distro:<prefix>";
    "line:<rollup id stem>" for one product's servicing branches;
    "edition-missing:<edition>"; "windows-release-unknown:<sku>";
    "windows-edition-unknown"; "several:<id>|<id>" when more than one fix remains
    and nothing here can say which; "none" for no fix recorded."""
    host = host or {}
    rollups = rollups or {}
    editions = host.get("editions") or ([host["edition"]] if host.get("edition") else [])
    edition = editions[0] if editions else None
    ids = [r for r in rollup_ids or [] if r]
    if not ids:
        return "none"

    windows = [(r, rollup_edition(r)) for r in ids]
    windows = [(r, e) for r, e in windows if e]
    others = [r for r in ids if not rollup_edition(r)]
    if windows:
        if not edition:
            if not others:
                return "windows-edition-unknown"
            ids = others
        else:
            # Newest record first; an older one only when the newest fits no
            # update listed. ACMEUK-LAP-DEMO-597 has a 26H2 record with no findings
            # beside the 25H2 record they came from.
            for candidate in editions:
                fits = [r for r, e in windows if _edition_fits(e, candidate)]
                if fits:
                    edition = candidate
                    break
            if edition[1] is None and {rollup_edition(r)[1] for r in fits} - {None}:
                # Windows 11 with no release on record fits 23H2's, 24H2's and
                # 25H2's update alike - and even one listed release may not be
                # this host's. Which one is not ours to guess.
                return "windows-release-unknown:" + edition[0]
            cus = [r for r in fits if _is_cu(r)]
            if cus:
                # The newest cumulative update for the edition closes this too.
                newest = (newest_cu or {}).get(rollup_edition(cus[0]))
                return newest or max(cus, key=lambda r: int((_KB.search(r) or [0, 0])[1]))
            nets = [r for r in fits if r.startswith("microsoft-dot_net_framework-")]
            if len(nets) == 1:
                return nets[0]
            if nets:
                mine = [r for r in nets if host.get("dotnet")
                        and host["dotnet"] in _dotnet_versions(str((rollups.get(r) or {}).get("summary") or ""))]
                if mine:
                    # Two KBs for the same framework: the newer carries the older.
                    return max(mine, key=lambda r: int((_KB.search(r) or [0, 0])[1]))
                return "several:" + "|".join(sorted(nets)[:6])
            if not others:
                return "edition-missing:" + edition[0] + (":" + edition[1] if edition[1] else "")
            # Listed for other editions only, beside a fix that is not about
            # Windows at all (SQL Server's SqlClient KB): that one is the job.
            ids = others

    distros = {distro_package(r)[0] for r in ids if distro_package(r)}
    if len(distros) == 1:
        return "distro:" + distros.pop()

    if len(ids) == 1:
        # One fix listed: that is the job, whatever the inventory says - on the
        # same row as its product line, or SQL Server 2022's lone GDR rollup
        # listed its 16 hosts a second time beside the 2022 line's 75.
        return "line:" + _line_of(ids[0]) if _line_of(ids[0]) else ids[0]

    verdicts = {r: branch_fit(r, host.get("products")) for r in ids}
    fits = [r for r in ids if verdicts[r] is True]
    if fits:
        lines = {_line_of(r) or r for r in fits}
        if len(lines) == 1:
            line = lines.pop()
            return "line:" + line if _line_of(fits[0]) else fits[0]
        # It runs two of the listed branches (Tomcat 9.0 and 11.0): each is a job.
        return "each:" + "|".join(sorted(fits)[:6])
    undecided = [r for r in ids if verdicts[r] is None]
    if not undecided:
        # Every fix names a branch, and the inventory has this host on none of them.
        return "several:" + "|".join(sorted(set(ids))[:6])
    ids = undecided

    latest = [r for r in ids if r.endswith(("upgrade-latest", "upgrade_latest"))]
    unbranched = [r for r in latest if not _BRANCHED.search(r)]
    if len(latest) == 1:
        return latest[0]
    if len(unbranched) == 1:
        return unbranched[0]
    if len(ids) == 1:
        return ids[0]
    return "several:" + "|".join(sorted(set(ids))[:6])


# ---------------------------------------------------------------- the page's filters


def cycle_of(v: dict, dates: list[str]) -> str:
    """As the page's cycleOf(): the newest Patch Tuesday on or before the date."""
    d = str(v.get("published") or v.get("first_seen") or "")[:10]
    if not d:
        return ""
    for c in dates:
        if d >= c:
            return c
    return "older"


def cves_of(v: dict) -> list[str]:
    seen = []
    for c in v.get("cve") or []:
        c = str(c).upper()
        if c.startswith("CVE-") and c not in seen:
            seen.append(c)
    return seen


def own_text(v: dict) -> str:
    """What a search reads on the finding itself."""
    return f"{v.get('title') or ''} {v.get('product') or ''} {' '.join(v.get('cve') or [])}".lower()


def fix_text(ids, rollups: dict) -> str:
    """What a search reads on the finding's fixes. A KB number is only ever in
    the fix -- "2026-10 Cumulative Update ... (KB5126646)" -- never in the
    finding, so "KB5126646" found nothing on Patch Tuesday."""
    return " ".join(f"{r} {(rollups.get(r) or {}).get('summary') or ''}" for r in ids or ()).lower()


def matches(v: dict, f: dict, dates: list[str], fixes: str = "") -> bool:
    """The page's matches(), less the estate scope (applied per device).
    `fixes`: fix_text() of the finding's rollups, so a search for a KB or a
    solution name finds the findings it fixes."""
    # One severity, or several comma-separated ("Critical,Severe": the export's
    # "Critical + severe").
    if f.get("sev") and str(v.get("severity") or "") not in f["sev"].split(","):
        return False
    if f.get("flag") == "exploited" and not v.get("exploited"):
        return False
    if f.get("flag") == "malware" and not v.get("malware"):
        return False
    if f.get("cycle") and cycle_of(v, dates) != f["cycle"]:
        return False
    q = (f.get("q") or "").lower()
    if q and q not in own_text(v) and q not in fixes:
        return False
    return True


# ---------------------------------------------------------------- grouping

def short(host) -> str:
    """The host name both sides agree on. The inventory writes some as
    "ACMEUK-LAP-DEMO-596 (192.0.2.55)", and splitting that at the first dot made
    eight laptops lose their known release; a bare address stays whole."""
    return short_host(host).upper()


def group(sweep: dict, solutions: dict, *, hosts: dict[str, dict], kinds: dict[str, str],
          cve_fixes: dict[str, tuple] | None = None, filters: dict | None = None) -> dict:
    """Group a sweep's findings by the fix each host needs.

    `hosts`: SHORT host -> {"edition", "products", "dotnet"} (fix_for_host);
    `kinds`: SHORT host -> 'endpoint' | 'server' | ... for the estate scope, as
    the page classifies it; `cve_fixes`: CVE -> (vendor, product, fixed_versions)
    for "upgrade to latest" target versions."""
    f = filters or {}
    dates = sweep.get("pt_dates") or []
    vid_rollups = solutions.get("vid_rollups") or {}
    rollups = solutions.get("rollups") or {}
    newest_cu = newest_cumulative_updates(rollups)
    scope = f.get("scope") or ""

    def kind_of(raw) -> str:
        # The page classifies a host it has no OS for by its name alone.
        return kinds.get(short(raw)) or host_kind(str(raw or ""), None)

    groups: dict[str, dict] = {}
    choice: dict[tuple, str] = {}
    findings = instances = critical = exploited = 0
    q = (f.get("q") or "").lower()
    for v in sweep.get("vulns") or []:
        ids = tuple(vid_rollups.get(v.get("vid")) or [])
        if not matches(v, f, dates, fix_text(ids, rollups) if q else ""):
            continue
        # Found by its fix, not by itself: then only the rows that fix names
        # belong in the result. KB5126646 is Server 2025's update; the same
        # finding's Windows 11 hosts need another KB, and listing that row
        # under a search for this one would answer a different question.
        by_fix = bool(q) and q not in own_text(v)
        devices = v.get("devices") or []
        if scope:
            devices = [d for d in devices if kind_of(d.get("host")) == scope]
            if not devices:
                continue
        capped = (v.get("device_count") or 0) > len(v.get("devices") or [])
        per_fix: dict[str, set[str]] = defaultdict(set)
        for d in devices:
            name = short(d.get("host"))
            if not name:
                continue
            # The sweep stores some hosts twice under one finding; a pair is one job.
            if any(name in s for s in per_fix.values()):
                continue
            key = choice.get((ids, name))
            if key is None:
                key = choice[(ids, name)] = fix_for_host(list(ids), hosts.get(name),
                                                         rollups=rollups, newest_cu=newest_cu)
            per_fix[key].add(name)
        if not devices and not scope:
            per_fix[fix_for_host(list(ids), None, rollups=rollups, newest_cu=newest_cu)] = set()
        if by_fix:
            per_fix = {k: n for k, n in per_fix.items()
                       if q in f"{k} {(groups.get(k) or _new_group(k, rollups))['title']}".lower()}
            if not per_fix:
                continue
        findings += 1
        critical += str(v.get("severity") or "") == "Critical"
        exploited += bool(v.get("exploited"))
        for key, names in per_fix.items():
            g = groups.get(key)
            if g is None:
                g = groups[key] = _new_group(key, rollups)
            g["_vids"].add(v.get("vid"))
            g["_hosts"].update(names)
            g["instances"] += len(names)
            instances += len(names)
            g["hosts_is_floor"] = g["hosts_is_floor"] or capped
            g["_cves"].update(cves_of(v))
            sev = str(v.get("severity") or "")
            if sev == "Critical":
                g["_critical"].add(v.get("vid"))
            elif sev == "Severe":
                g["_severe"].add(v.get("vid"))
            if v.get("exploited"):
                g["_exploited"].add(v.get("vid"))
            if v.get("malware"):
                g["_malware"].add(v.get("vid"))
            if v.get("cvss") is not None:
                g["max_cvss"] = max(g["max_cvss"] or 0, float(v["cvss"]))
            if len(g["sample_findings"]) < 25:
                g["sample_findings"].append({"vid": v.get("vid"), "title": v.get("title"),
                                             "severity": v.get("severity"), "cvss": v.get("cvss"),
                                             "exploited": bool(v.get("exploited"))})
            if key.startswith("distro:"):
                g["_packages"].update(distro_package(r)[1] for r in ids if distro_package(r))

    # Distinct: a finding in two "several" groups (two hosts, two choices) is one.
    ambiguous = {vid for g in groups.values() if g["kind"] == "several" for vid in g["_vids"]}
    out = []
    for g in _merge_same_titles(groups.values()):
        g["findings"] = len(g.pop("_vids"))
        names = sorted(g.pop("_hosts"))
        g["hosts"], g["host_list"] = len(names), names
        cves = sorted(g.pop("_cves"))
        g["cve_count"], g["cves"] = len(cves), cves[:200]
        for k in ("critical", "severe", "exploited", "malware"):
            g[k] = len(g.pop("_" + k))
        g["packages"] = sorted(g.pop("_packages"))[:30]
        g["target_version"] = _target_version(g, cves, cve_fixes or {})
        out.append(g)
    # The risk a job removes, worst first: exploited, then critical, then reach.
    out.sort(key=lambda g: (-g["exploited"], -g["critical"], -g["instances"], g["title"]))
    # Distinct findings, as the Findings view counts them: one needing
    # different fixes on different hosts sits in several groups.
    return {"groups": out, "findings": findings, "instances": instances,
            "critical_findings": critical, "exploited_findings": exploited,
            "ambiguous_findings": len(ambiguous)}


def _merge_same_titles(groups) -> list[dict]:
    """One row per job as a reader sees it: Rapid7 files "Upgrade Rapid7 Insight
    Agent to version 4.0.6.14" under two ids, which read as two identical rows."""
    by_title: dict[str, dict] = {}
    for g in groups:
        first = by_title.get(g["title"])
        if first is None:
            by_title[g["title"]] = g
            continue
        if first["kind"] != g["kind"]:
            by_title[g["key"]] = g          # same words, different kind of job: kept apart
            continue
        for k in ("_vids", "_hosts", "_cves", "_critical", "_severe", "_exploited", "_malware",
                  "_packages"):
            first[k] |= g[k]
        first["instances"] += g["instances"]
        first["hosts_is_floor"] = first["hosts_is_floor"] or g["hosts_is_floor"]
        if g["max_cvss"] is not None:
            first["max_cvss"] = max(first["max_cvss"] or 0, g["max_cvss"])
        first["sample_findings"] = (first["sample_findings"] + g["sample_findings"])[:25]
    return list(by_title.values())


def _new_group(key: str, rollups: dict) -> dict:
    kind, title, steps = "fix", key, ""
    if key == "none":
        kind, title = "none", "No fix recorded by Rapid7"
    elif key.startswith("distro:"):
        prefix = key.split(":", 1)[1]
        kind, title = "distro", f"{DISTROS.get(prefix, prefix)}: install the package updates"
    elif key.startswith("line:"):
        stem = key.split(":", 1)[1]
        m = re.match(r"microsoft-(sql_server|visual_studio|office)_(\d{4})", stem)
        product = (m.group(1).replace("_", " ").title().replace("Sql", "SQL") + " " + m.group(2)) if m else stem
        if m and m.group(1) == "office":
            title = f"Upgrade Microsoft {product} and its apps to the latest version"
        else:
            where = "servicing branch (CU or GDR)" if m and m.group(1) == "sql_server" else "channel"
            title = f"Update Microsoft {product} to the latest version in its {where}"
    elif key.startswith("windows-release-unknown:"):
        kind = "edition_unknown"
        title = (f"{_edition_label((key.split(':', 1)[1], None))} with no release on record: "
                 "its cumulative update depends on the release")
    elif key == "windows-edition-unknown":
        kind = "edition_unknown"
        title = "Windows hosts with no edition on record: the update depends on the edition"
    elif key.startswith("edition-missing:"):
        kind = "edition_missing"
        _, sku, *rel = key.split(":")
        title = (f"No update listed for {_edition_label((sku, rel[0] if rel else None))}: Rapid7 "
                 "names updates for other Windows editions only")
    elif key.startswith("each:"):
        kind = "each"
        names = [(rollups.get(r) or {}).get("summary") or r for r in key.split(":", 1)[1].split("|")]
        title = "Needed for each installed version: " + "; ".join(names)
    elif key.startswith("several:"):
        kind = "several"
        names = [(rollups.get(r) or {}).get("summary") or r for r in key.split(":", 1)[1].split("|")]
        title = "One of these, depending on the installed version: " + "; ".join(names)
    else:
        r = rollups.get(key) or {}
        title = r.get("summary") or r.get("fix") or key
        steps = r.get("steps") or ""
        edition = rollup_edition(key)
        named = re.sub(r"[^a-z0-9 ]", " ", title.lower())
        if edition and not all(w in named.split() for w in _edition_label(edition).lower().split()):
            # .NET rollups share one title across editions ("KB5127690 for
            # .NET Framework 3.5/4.8.1"), so two rows read identically.
            title = f"{title} ({_edition_label(edition)})"
        kind = "windows_update" if rollup_edition(key) else (
            "upgrade_latest" if key.endswith(("upgrade-latest", "upgrade_latest")) else "fix")
    return {"key": key, "kind": kind, "title": title, "steps": steps[:400],
            "instances": 0, "hosts_is_floor": False, "max_cvss": None, "sample_findings": [],
            "_vids": set(), "_hosts": set(), "_cves": set(), "_critical": set(),
            "_severe": set(), "_exploited": set(), "_malware": set(), "_packages": set()}


_PRODUCT_OF_LATEST = re.compile(r"^(.*?)-upgrade[-_]latest$")
_BRANCH_OF_LATEST = re.compile(r"(\d+)_(\d+)(?:_x)?-upgrade[-_]latest$")


def _target_version(g: dict, cves: list[str], cve_fixes: dict) -> str | None:
    """"Upgrade to the latest Chrome" names no version. The newest fixed version
    among this group's CVEs that are filed under the same product is the lowest
    release that closes all of them. None when no CVE record says."""
    if g["kind"] != "upgrade_latest":
        return None
    m = _PRODUCT_OF_LATEST.match(g["key"])
    words = [w for w in re.split(r"[-_]", m.group(1) if m else "") if len(w) > 2
             and not w.isdigit() and w not in ("microsoft", "google", "mozilla", "apache",
                                               "click", "run")]
    if not words:
        return None
    # A CVE's fixed versions are one per branch ("2.3.6", "8.0.21", "9.0.10").
    # A branch rollup ("tomcat-10_1_x") takes only its own branch's; the highest
    # across all of them named 11.0.22 to the Tomcat 10.1 hosts.
    branch = _BRANCH_OF_LATEST.search(g["key"])
    prefix = f"{branch[1]}.{branch[2]}." if branch else None
    best, stated, total, majors = None, 0, 0, set()
    for c in cves:
        vendor, product, fixed = cve_fixes.get(c) or (None, None, None)
        name = f"{vendor or ''} {product or ''}".lower()
        if vendor is not None and not all(w in name for w in words):
            continue            # a CVE filed under another product says nothing here
        total += 1
        versions = [str(v) for v in fixed or [] if parse(str(v))
                    and (prefix is None or str(v).startswith(prefix))]
        if versions:
            stated += 1
        for ver in versions:
            majors.add(parse(ver)[0])
            if best is None or parse(ver) > parse(best):
                best = ver
    g["target_version_coverage"] = {"cves_stating_a_fix": stated, "cves": total}
    # Only when EVERY CVE states its fix: the newest CVEs often carry none yet,
    # and the highest of the rest then sits BELOW builds Rapid7 still flags
    # (Chrome: 155.0.8059.84 named while hosts on .85 were still reported). And
    # with no branch in the fix, only when the fixes share one major line: a
    # MongoDB 4.0 host was told 8.3.3.
    if not total or stated != total or (prefix is None and len(majors) > 1):
        return None
    return best
