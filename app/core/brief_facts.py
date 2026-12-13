"""What the AI brief is allowed to know: a facts pack built from the board.

THE BOARD RANKS, THE MODEL WRITES. Every list here is already ordered by the
signals the board itself uses -- on CISA KEV, a published exploit or malware
kit, critical severity, how many hosts, how long it has been open -- and each
item carries those reasons in `why`. The model is told to keep the order. An
AI deciding on its own what Workplace IT should do first is the part of this that
should not be trusted, so it is not asked to.

EVERY ITEM HAS A `ref` (Q1, E3, N2 ...). The model must cite them; the page
links each one back to its row, and anything it says that cannot be traced to a
ref, a CVE in the pack or a number in the pack is flagged (see brief_ai.py).

NO ASSET NAMES LEAVE THE NETWORK. Hosts go out as HOST-1, HOST-2 ... and
Checkmarx repositories as REPO-1 ...; the mapping stays here and the page puts
the real names back. Having the organisation's own OpenAI key does not make sending
hostnames fine; a key is not a data agreement, so that stays the security
team's call -- `settings.brief_send_hostnames` is the one switch if they approve.
IPs are never included at all.

Reads the VM half's caches directly, the same documented exception as
app/routes/software.py and app/jobs/morning.py: the alternative is this process
making HTTP calls to itself through its own mount.
"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import ai_guard
from app.core.hostnames import short_host as _short
from app.core.software_hostkind import host_kind
from app.models import Action, JobRun, KevEntry

AUDIENCES = {
    "soc": ("SOC", "the SOC analyst who triages threat intelligence and decides what is "
                   "escalated and to whom"),
    "workplaceit": ("Workplace IT", "Workplace IT, who patch Windows and Mac laptops and desktops "
                                    "through NinjaOne. They do not own servers"),
    "servers": ("Servers", "the infrastructure team who own servers. No server patch tool feeds "
                           "this dashboard, so the brief is about which findings to fix first"),
    "dev": ("Developers", "the development teams. Their findings are code dependencies "
                          "(npm and similar) from Checkmarx and malicious-package feeds"),
}
KINDS = ("summary", "priorities")

# List lengths. Enough to act on in a morning; small enough that the prompt
# stays a few thousand tokens.
TOP = {"queue": 8, "intel": 6, "findings": 8, "patches": 6, "hosts": 5, "kev": 5,
       "movers": 3, "packages": 6}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _vm():
    """The VM half's flat modules (cache, uk_scope). On sys.path once the app
    has mounted it; put there here too so this works on its own (tests, CLI)."""
    from app.vm_mount import VM_DIR

    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import cache  # noqa: E402
    import uk_scope  # noqa: E402

    return cache, uk_scope


def _clip(text, n=110) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def _days_since(iso) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return max(0, (_utcnow() - dt).days)


class Placeholders:
    """Real name -> HOST-n (or REPO-n), stable within one pack."""

    def __init__(self, prefix: str, send_real: bool = False):
        self.prefix, self.send_real = prefix, send_real
        self._by_key: dict[str, str] = {}
        self.real: dict[str, str] = {}          # placeholder -> real name

    def __call__(self, name) -> str:
        if self.send_real:
            return str(name)
        key = _short(name) if self.prefix == "HOST" else str(name).lower()
        if key not in self._by_key:
            token = f"{self.prefix}-{len(self._by_key) + 1}"
            self._by_key[key] = token
            self.real[token] = str(name)
        return self._by_key[key]


# The longest any one string in a facts pack may be. Titles and
# summaries are clipped far shorter where they are added; this is the backstop.
PACK_TEXT_MAX = 2000


class Pack:
    """Collects sections and hands out refs."""

    def __init__(self, send_real_names: bool):
        self.hosts = Placeholders("HOST", send_real_names)
        self.repos = Placeholders("REPO", send_real_names)
        self.sections: dict[str, dict] = {}
        self._n: Counter = Counter()

    def add(self, section: str, about: str, letter: str, items: list[dict], **extra) -> None:
        base, n = section, 2
        while section in self.sections:          # a second call of the same tool
            section, n = f"{base}_{n}", n + 1
        for it in items:
            self._n[letter] += 1
            it["ref"] = f"{letter}{self._n[letter]}"
            # Every string the brief or a chat tool hands the model, as a reader
            # would see it: no zero-width or bidi characters, no hidden HTML, no
            # fake <untrusted_data> delimiters, no field longer than a page
            # (app/core/ai_guard.py). In place, so a caller holding
            # the item still holds what the pack holds.
            for k, v in it.items():
                it[k] = ai_guard.clean_deep(v, PACK_TEXT_MAX)
        self.sections[section] = {"about": about, **ai_guard.clean_deep(extra, PACK_TEXT_MAX),
                                  "items": items}


# ------------------------------------------------------------- sources

def _kev_ids(session: Session) -> dict[str, str]:
    """cve -> the catalogue listing it ("cisa" or "vulncheck"). A dict, so
    `c in kev` still works for callers that only ask "exploited?"."""
    return dict(session.execute(select(KevEntry.cve_id, KevEntry.source)).all())


def _kev_rank(kev, cves) -> int:
    """2 = on CISA KEV, 1 = VulnCheck only, 0 = neither. A plain set (older
    callers, tests) means CISA, as it did before VulnCheck was switched on."""
    hits = [c for c in cves if c in kev]
    if not hits:
        return 0
    if not isinstance(kev, dict):
        return 2
    return 2 if any(kev[c] == "cisa" for c in hits) else 1


def _sweep_findings(cache, uk_scope) -> tuple[dict, str | None]:
    """aged ∪ fresh by vulnerability, UK/IE hosts only, merged per host.

    Aged is >=90 days and fresh <=365, so they overlap; hosts are unioned, never
    summed (the CVE search has the same rule -- vm/cve_lookup.py).
    """
    _, oor = cache.load(uk_scope.OUT_OF_REGION_KEY)
    out = {_short(h) for h in (oor or [])}
    found: dict[str, dict] = {}
    dated = []
    for key in ("rapid7_aged_eu", "rapid7_fresh_eu"):
        fetched_at, data = cache.load(key)
        if not data:
            continue
        dated.append(fetched_at)
        for v in data.get("vulns") or []:
            listed = v.get("devices") or []
            devices = [d for d in listed if _short(d.get("host")) not in out]
            # Machines, not device entries: one machine is often listed twice
            # under different network names.
            # Only the entries the sweep did not list may be
            # more machines.
            unlisted = max(0, (v.get("device_count") or 0) - len(listed))
            total = len({_short(d.get("host")) for d in devices}) + unlisted
            if not total:
                continue
            f = found.setdefault(v["vid"], {
                "vid": v["vid"], "cves": sorted({c.upper() for c in v.get("cve") or []}),
                "title": v.get("title") or v["vid"], "severity": v.get("severity") or "",
                "product": v.get("product") or "",
                "cvss": v.get("cvss"), "exploit": bool(v.get("exploited") or v.get("malware")),
                "hosts": {}, "floor": 0, "oldest": 0})
            f["floor"] = max(f["floor"], total)
            for d in devices:
                k = _short(d.get("host"))
                f["hosts"][k] = d.get("host")
                f["oldest"] = max(f["oldest"], d.get("age_days") or 0)
    return found, (min(dated) if dated else None)


def _kinds(cache) -> dict[str, str]:
    """short host -> endpoint/server/other/unknown, by the board's own classifier."""
    _, assets = cache.load("rapid7_assets")
    return {_short(a.get("host_name")): host_kind(a.get("host_name") or "", a.get("os_name"))
            for a in (assets or [])}


def _rank_findings(found: dict, kev: set[str], scope=None, kinds=None) -> list[dict]:
    """Ranked the way the Sweeps page triages: KEV, then exploit, then critical,
    then host count, then age. `scope` restricts to endpoint or server hosts."""
    rows = []
    for f in found.values():
        hosts = f["hosts"]
        if scope:
            hosts = {k: h for k, h in hosts.items()
                     if (kinds.get(k) or host_kind(h or "", None)) == scope}
            n, at_least = len(hosts), len(f["hosts"]) < f["floor"]
        else:
            n = max(len(hosts), f["floor"])
            at_least = len(hosts) < f["floor"]
        if not n:
            continue
        on_kev = _kev_rank(kev, f["cves"])
        rows.append((f, n, at_least, on_kev))
    sev = {"critical": 2, "severe": 1}
    rows.sort(key=lambda r: (r[3], r[0]["exploit"], sev.get(r[0]["severity"].lower(), 0),
                             r[1], r[0]["oldest"]), reverse=True)
    return rows


def _finding_items(rows, scope_word="hosts") -> list[dict]:
    items = []
    for f, n, at_least, on_kev in rows:
        why = []
        if on_kev == 2:
            why.append("on CISA KEV (exploited in the wild)")
        elif on_kev:
            why.append("on VulnCheck's exploited list (not on CISA KEV)")
        if f["exploit"]:
            why.append("public exploit or malware kit")
        if f["severity"]:
            why.append(f["severity"].lower())
        items.append({"cve": f["cves"][:2], "title": _clip(f["title"]), "severity": f["severity"],
                      "cvss": f["cvss"], scope_word: n, "count_is_a_floor": at_least,
                      "oldest_open_days": f["oldest"], "why": why})
    return items


# ------------------------------------------------------------ sections

def _data_status(pack: Pack, session: Session, sweep_at, cache) -> None:
    from app.config import settings
    from app.routes.freshness import freshness

    f = freshness(session=session)
    last = session.execute(
        select(JobRun.finished_at).where(JobRun.job == "morning", JobRun.status.in_(("ok", "degraded")))
        .order_by(JobRun.finished_at.desc()).limit(1)).scalar()
    patch_at, _ = cache.load("ninja_patches")
    pack.add("data_status", "How current the data behind this brief is.", "D", [{
        "board_current": bool(f["current"]),
        "stale_inputs": list(f["stale_critical"]) + list(f["unknown_critical"]),
        "last_full_refresh": last.isoformat(timespec="minutes") if last else None,
        "console_sweep_at": str(sweep_at)[:16] if sweep_at else None,
        "patch_data_at": str(patch_at)[:16] if patch_at else None,
        "automatic_refresh": "on" if settings.auto_refresh else "paused - refreshed by hand",
    }])


def _queue(pack: Pack, session: Session, n: int) -> None:
    from app.routes.wall import queue

    rows = queue(session, limit=n)
    counts = dict(session.execute(
        select(Action.priority, func.count()).where(Action.state == "open").group_by(Action.priority)).all())
    pack.add("action_queue",
             "The board's open action queue, already ranked (P1 first, then by score: exploited, recent, severe, widespread).",
             "Q", [{"priority": r["priority"], "title": _clip(r["title"], 120),
                    "detail": _clip(r["detail"], 120), "open_days": r["age_days"],
                    "cve": r["source_label"] if str(r["source_label"] or "").startswith("CVE-") else None}
                   for r in rows],
             open_by_priority=counts)


def _intel(pack: Pack, session: Session, n: int, lane: str | None = None) -> None:
    from app.routes.intel import intel

    for since in ("today", "3d"):
        d = intel(session=session, since=since, org=None, limit=0)
        rows = [r for r in d["exploited"] + d["watching"] if r["org"]]
        if lane:
            rows = [r for r in rows if r["lane_key"] == lane]
        if rows or since == "3d":
            break
    exploited_ids = {r["item_id"] for r in d["exploited"]}
    pack.add("intel", f"Threat intel naming something Acme runs, published in the last "
                      f"{'day' if since == 'today' else '3 days'}; reported exploitation first.",
             "I", [{"title": _clip(r["title"], 120), "source": r["source"],
                    "published": str(r["published_at"])[:10], "exploitation_reported": r["item_id"] in exploited_ids,
                    "cve": r["cve_id"], "why": r["why"][:3]} for r in rows[:n]],
             total_in_window=len(rows), window=since)


def _kev(pack: Pack, session: Session, found: dict, n: int) -> None:
    since = date.today() - timedelta(days=7)
    # CISA's additions only: the section says so, and VulnCheck adds a hundred
    # or more a week, which would bury the handful CISA confirms.
    rows = session.execute(select(KevEntry).where(KevEntry.date_added >= since,
                                                  KevEntry.source == "cisa")
                           .order_by(KevEntry.date_added.desc())).scalars().all()
    by_cve = defaultdict(set)
    for f in found.values():
        for c in f["cves"]:
            by_cve[c].update(f["hosts"])
    items = [{"cve": k.cve_id, "name": _clip(k.name or f"{k.vendor} {k.product}", 90),
              "added": str(k.date_added), "due": str(k.due_date) if k.due_date else None,
              "ransomware_use": bool(k.known_ransomware), "rapid7_hosts": len(by_cve.get(k.cve_id, ()))}
             for k in rows]
    items.sort(key=lambda x: (x["rapid7_hosts"] > 0, x["rapid7_hosts"]), reverse=True)
    pack.add("kev_new", "Added to CISA's Known Exploited list in the last 7 days, with how many "
                        "UK/IE hosts Rapid7 reports each on (0 = not seen on our estate).",
             "K", items[:n], added_this_week=len(items),
             on_our_estate=sum(1 for i in items if i["rapid7_hosts"]))


def _movers(pack: Pack, session: Session, n: int) -> None:
    from app.routes.threats import movers

    rising = [m for m in movers(session=session, limit=10) if (m.get("delta") or 0) > 0][:n]
    pack.add("epss_rising", "CVEs on our estate whose exploit likelihood (EPSS) rose most "
                            "over 30 days.", "M",
             [{"cve": m["cve_id"], "epss_from": round(m["start"], 3), "epss_to": round(m["end"], 3)}
              for m in rising])


def _estate(pack: Pack, found: dict, kev: set, n: int, cache) -> None:
    _, assets = cache.load("rapid7_assets")
    rows = _rank_findings(found, kev)
    pack.add("estate_findings", "Open Rapid7 findings across UK/IE, ranked: KEV, then exploit, "
                                "then critical, then hosts, then age.", "E",
             _finding_items(rows[:n]),
             assets_assessed=len(assets or []),
             hosts_with_known_exploit=sum(1 for a in (assets or []) if (a.get("exploits") or 0) > 0),
             distinct_open_findings=len(found),
             critical_with_exploit=sum(1 for f, *_ in rows if f["exploit"] and f["severity"].lower() == "critical"))


def _scoped_findings(pack: Pack, found: dict, kev: set, kinds: dict, scope: str, n: int,
                     section: str, about: str, letter: str) -> None:
    rows = _rank_findings(found, kev, scope=scope, kinds=kinds)
    word = "endpoints" if scope == "endpoint" else "servers"
    pack.add(section, about, letter, _finding_items(rows[:n], word),
             findings_on_these_hosts=len(rows),
             critical_with_exploit=sum(1 for f, *_ in rows if f["exploit"] and f["severity"].lower() == "critical"))


def _patch_tuesday(pack: Pack, cache, uk_scope, kinds: dict, scope: str | None) -> None:
    _, pt = cache.load("rapid7_pt_eu")
    if not pt or not pt.get("pt_dates"):
        return
    latest = pt["pt_dates"][0]
    _, oor = cache.load(uk_scope.OUT_OF_REGION_KEY)
    out = {_short(h) for h in (oor or [])}
    crit, hosts = 0, set()
    for v in pt.get("vulns") or []:
        if str(v.get("published") or "")[:10] != latest:
            continue
        hs = {_short(d.get("host")) for d in v.get("devices") or []} - out
        if scope:
            hs = {h for h in hs if (kinds.get(h) or host_kind(h, None)) == scope}
        if not hs:
            continue
        hosts |= hs
        crit += (v.get("severity") or "").lower() == "critical"
    pack.add(f"patch_tuesday{'_' + scope if scope else ''}",
             f"The latest Patch Tuesday cycle ({latest}) still open"
             f"{' on ' + scope + 's' if scope else ''}.", "T",
             [{"cycle": latest, "critical_findings_open": crit, "hosts_affected": len(hosts),
               "count_is_a_floor": True}])


def _ninja(pack: Pack, cache, n_patches: int, n_hosts: int, brief: bool = False) -> None:
    at, rows = cache.load("ninja_patches")
    rows = rows or []
    status = Counter(r.get("status") for r in rows)
    sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    by_patch = defaultdict(lambda: {"devices": set(), "failed": 0, "missed": 0, "sev": "", "age": 0})
    for r in rows:
        if r.get("status") not in ("failed", "missed"):
            continue
        p = by_patch[_clip(r.get("patch"), 90)]
        p["devices"].add(_short(r.get("asset")))
        p[r["status"]] += 1
        if sev_rank.get(r.get("sev") or "", -1) > sev_rank.get(p["sev"], -1):
            p["sev"] = r.get("sev") or ""
        p["age"] = max(p["age"], r.get("age") or 0)
    patches = sorted(by_patch.items(), key=lambda kv: (sev_rank.get(kv[1]["sev"], -1),
                                                       kv[1]["failed"] > 0, len(kv[1]["devices"])),
                     reverse=True)
    items = [{"patch": name, "severity": p["sev"] or "unrated", "devices": len(p["devices"]),
              "failed": p["failed"], "missed": p["missed"], "oldest_days": p["age"],
              "why": [w for w in (p["sev"] in ("critical", "high") and f"{p['sev']} severity",
                                  p["failed"] and "install failed") if w]}
             for name, p in patches[:n_patches]]
    totals = {"failed": status.get("failed", 0), "missed": status.get("missed", 0),
              "awaiting_reboot": status.get("reboot", 0),
              "missed_critical_or_high": sum(1 for r in rows if r.get("status") == "missed"
                                             and r.get("sev") in ("critical", "high")),
              "data_at": str(at)[:16] if at else None}
    # In a summary the totals ARE the item: every point the model makes has to
    # cite a ref, so a section with totals but no items could not be mentioned
    # at all -- the first summary skipped Workplace IT patching entirely for that.
    pack.add("workplace_it_patches", "NinjaOne patch state for UK/IE workstations: failed and missed "
                                "installs, ranked by severity, then failures, then devices.", "N",
             [dict(totals, top_patch=items[0]["patch"] if items else None)] if brief else items,
             **({} if brief else totals))
    if brief:
        return
    per_host = defaultdict(lambda: {"failed": 0, "crit_high": 0, "offline": False, "last_seen": None})
    for r in rows:
        h = per_host[r.get("asset")]
        h["failed"] += r.get("status") == "failed"
        h["crit_high"] += r.get("status") in ("failed", "missed") and r.get("sev") in ("critical", "high")
        h["offline"] = h["offline"] or bool(r.get("offline"))
        h["last_seen"] = r.get("last_seen")
    worst = sorted(per_host.items(), key=lambda kv: (kv[1]["crit_high"], kv[1]["failed"]), reverse=True)
    pack.add("workplace_it_devices", "Workstations with the most critical/high patches outstanding. "
                                "Hosts are placeholders; the page shows the real names.", "H",
             [{"host": pack.hosts(name), "critical_or_high_outstanding": h["crit_high"],
               "failed_installs": h["failed"], "offline": h["offline"],
               "last_seen_days": h["last_seen"]}
              for name, h in worst[:n_hosts] if h["crit_high"] or h["failed"]])


def _server_hosts(pack: Pack, cache, n: int) -> None:
    _, assets = cache.load("rapid7_assets")
    servers = [a for a in (assets or [])
               if host_kind(a.get("host_name") or "", a.get("os_name")) == "server"]
    servers.sort(key=lambda a: ((a.get("exploits") or 0) > 0, a.get("critical_vulns") or 0,
                                a.get("risk_score") or 0), reverse=True)
    pack.add("server_hosts", "Servers carrying the most critical findings with known exploits "
                             "(Rapid7). Hosts are placeholders.", "S",
             [{"host": pack.hosts(a.get("host_name")), "critical_findings": a.get("critical_vulns") or 0,
               "with_known_exploit": a.get("exploits") or 0, "os": _clip(a.get("os_name"), 50)}
              for a in servers[:n] if a.get("critical_vulns")],
             servers_assessed=len(servers),
             servers_with_known_exploit=sum(1 for a in servers if (a.get("exploits") or 0) > 0))


def _packages(pack: Pack, session: Session, n: int, brief: bool = False) -> None:
    from app.routes.software import malicious_packages, package_advisories

    mp = malicious_packages()
    hits = mp.get("hits") or []
    items = [{"package": h.get("name"), "version": h.get("version"), "ecosystem": h.get("ecosystem"),
              "record": (h.get("osv_ids") or [None])[0],
              "basis": ("our version is in the malicious range" if h.get("match_basis") in ("exact", "range")
                        else "whole package flagged; version not proven malicious"),
              "dev_only": bool(h.get("dev_only")), "relation": h.get("relation"),
              "projects": [pack.repos(p) for p in (h.get("projects") or [])[:4]],
              "project_count": h.get("project_count") or 0,
              "scan_age_days": _days_since(h.get("oldest_scan"))} for h in hits]
    adv = package_advisories(days=7, session=session)
    totals = {"malicious_versions": mp.get("malicious_versions") or 0,
              "whole_package_flags": mp.get("package_level") or 0,
              "versions_checked": mp.get("versions_checked") or 0,
              "advisories_naming_our_packages_7d": adv.get("matched") or 0,
              "malicious_package_advisories_7d": adv.get("malicious_matched") or 0}
    # Totals as the item in a summary, for the reason given in _ninja.
    pack.add("dev_packages", "Known-malicious package versions in our dependency tree (OSV.dev, "
                             "version compared). Repositories are placeholders.", "P",
             [dict(totals, scan_age_days=items[0]["scan_age_days"] if items else None)] if brief
             else items[:n], **({} if brief else totals))


# --------------------------------------------------------------- entry

def build(session: Session, kind: str, audience: str | None, *, send_real_names: bool = False,
          pack: Pack | None = None) -> Pack:
    """The facts pack for one brief. `audience` is required for priorities.

    `pack` lets a question (ask_tools.board_overview) add these sections to the
    pack it is already building, so placeholders and refs stay unique across
    every tool the model calls for one question."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    if kind == "priorities" and audience not in AUDIENCES:
        raise ValueError(f"audience must be one of {tuple(AUDIENCES)}")
    cache, uk_scope = _vm()
    pack = pack if pack is not None else Pack(send_real_names)
    found, sweep_at = _sweep_findings(cache, uk_scope)
    kev = _kev_ids(session)
    _data_status(pack, session, sweep_at, cache)

    if kind == "summary":
        _intel(pack, session, 4)
        _queue(pack, session, 3)
        _kev(pack, session, found, 3)
        _estate(pack, found, kev, 3, cache)
        _patch_tuesday(pack, cache, uk_scope, {}, None)
        _ninja(pack, cache, 1, 0, brief=True)
        _packages(pack, session, 0, brief=True)
        return pack

    kinds = _kinds(cache) if audience in ("workplaceit", "servers") else {}
    if audience == "soc":
        _queue(pack, session, TOP["queue"])
        _kev(pack, session, found, TOP["kev"])
        _intel(pack, session, TOP["intel"])
        _estate(pack, found, kev, TOP["findings"], cache)
        _movers(pack, session, TOP["movers"])
        _packages(pack, session, 3)
    elif audience == "workplaceit":
        _ninja(pack, cache, TOP["patches"], TOP["hosts"])
        _scoped_findings(pack, found, kev, kinds, "endpoint", TOP["findings"], "endpoint_findings",
                         "Rapid7 findings on workstations, ranked: KEV, exploit, critical, "
                         "endpoints affected, age.", "E")
        _patch_tuesday(pack, cache, uk_scope, kinds, "endpoint")
    elif audience == "servers":
        _scoped_findings(pack, found, kev, kinds, "server", TOP["findings"], "server_findings",
                         "Rapid7 findings on servers, ranked: KEV, exploit, critical, servers "
                         "affected, age.", "E")
        _server_hosts(pack, cache, TOP["hosts"])
        _patch_tuesday(pack, cache, uk_scope, kinds, "server")
    else:
        _packages(pack, session, TOP["packages"])
        _intel(pack, session, TOP["intel"], lane="malicious_package")
    return pack


def facts_json(pack: Pack) -> dict:
    """What is sent: sections only, no placeholder map."""
    return {"generated_at": _utcnow().isoformat(timespec="minutes"), "sections": pack.sections}
