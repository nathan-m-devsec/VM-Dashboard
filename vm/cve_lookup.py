"""Is Rapid7 reporting this CVE on our estate?

The question behind the magnifying glass in the top bar: paste CVE IDs, get a
straight answer per CVE. Two sources, and they answer slightly different things:

  SWEEP -- the cached console sweeps (aged + fresh). Instant, no VPN, but only
  as current as the last manual sweep. Between them those two hold every open
  finding: aged is everything >= 90 days old, fresh everything <= 365, so they
  overlap in the middle and are merged per host here, never summed.

  LIVE -- the configured Rapid7 console, asked now. Needs the VPN, ~1-4 s per CVE, and
  it is the only source that can tell "Rapid7 has no check for this CVE" from
  "Rapid7 checks for it and found nothing". From the sweep those two look
  identical, and this module never lets them read the same.

Answers, per CVE:
  reported      found on N hosts (UK & Ireland only, same rule as every page)
  not_in_sweep  sweep only: absent from the sweep -- NOT the same as clean
  not_found     live: Rapid7 has a check, and no in-scope host has it
  no_check      live: Rapid7 has no check for this CVE at all
  unavailable   live: the console could not be asked (usually the VPN)
  error         live: the console answered with an error

Search uses exact CVE IDs. The live lookup also distinguishes an advisory with
no scanner check from an advisory with a check that found no affected hosts.

READ-ONLY. Search and GET calls only; nothing is written to the console.
Nothing is written to disk either: live answers are remembered in memory for
ten minutes, so a second paste of the same list is instant.
"""
from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

import cache
import uk_scope

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Per search. A pasted advisory can name hundreds; the panel says how many were
# left out rather than quietly checking the first fifty.
MAX_CVES = 50
# Per live request. The panel sends one CVE per request so rows fill in as they
# land; this only bounds a caller that batches.
MAX_LIVE_PER_REQUEST = 5

SWEEPS = (("rapid7_aged_eu", "aged"), ("rapid7_fresh_eu", "fresh"))

# Hosts returned per CVE. The count is always the true one; this bounds the list.
HOST_LIST_CAP = 500

LIVE_TTL_S = 600
# After a connect failure, answer "unavailable" at once for this long instead of
# making every remaining CVE wait out its own ten-second connect timeout.
UNREACHABLE_TTL_S = 60
# Checks whose host lists are fetched to say WHICH check fired. Old CVEs carry
# dozens (one per distro); the host count never depends on this, only the
# attribution does, and the answer says when it was cut short.
MAX_ATTRIBUTION_CHECKS = 25
# Never more than this many lookups talking to the console at once, whoever
# asks. It is the same console the sweeps use.
_CONSOLE_SLOTS = threading.BoundedSemaphore(4)

# "family-unaffected-vulns" pseudo-checks list every CVE a distro family is NOT
# affected by -- 18,372 CVEs on one of them. They are bookkeeping, not findings,
# and attributing a host to one would read as the opposite of what it means.
_PSEUDO_CHECK = re.compile(r"-unaffected-vulns$")

_memo: dict[str, tuple[float, dict]] = {}
_memo_lock = threading.Lock()
_unreachable_until = 0.0


def extract_cves(raw) -> list[str]:
    """Every CVE ID in a string or list, upper-cased, de-duplicated, in order.

    Takes anything: one ID, a list, or a pasted advisory paragraph.
    """
    text = " ".join(map(str, raw)) if isinstance(raw, (list, tuple)) else str(raw or "")
    seen, out = set(), []
    for m in CVE_RE.findall(text):
        c = m.upper()
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _out_of_region() -> set[str]:
    _, names = cache.load(uk_scope.OUT_OF_REGION_KEY)
    return {uk_scope.short(h) for h in (names or [])}


# ------------------------------------------------------------------- sweep

def sweep_lookup(cves: list[str]) -> dict:
    """Answer from the cached sweeps. ~0.5 s: both files are read per call
    rather than held, because holding them parsed costs hundreds of MB for a
    tool somebody uses a few times a day."""
    out = _out_of_region()
    wanted = set(cves)
    per = {c: {"checks": {}, "hosts": {}, "capped": False} for c in cves}
    sources, missing = {}, []

    for key, label in SWEEPS:
        fetched_at, data = cache.load(key)
        if not data:
            missing.append(label)
            continue
        sources[label] = fetched_at
        for v in data.get("vulns") or []:
            hit = wanted.intersection(str(c).upper() for c in (v.get("cve") or []))
            if not hit:
                continue
            listed = v.get("devices") or []
            devices = [d for d in listed if uk_scope.short(d.get("host")) not in out]
            # device_count is the true total; the list is a capped sample. Reduce
            # the total by what the scope dropped -- the rule uk_scope uses.
            total = max(len(devices), (v.get("device_count") or 0) - (len(listed) - len(devices)))
            for c in hit:
                e = per[c]
                chk = e["checks"].setdefault(v["vid"], {
                    "vid": v["vid"], "title": v.get("title") or v["vid"],
                    "severity": v.get("severity") or "", "cvss": v.get("cvss"),
                    "exploited": bool(v.get("exploited")), "malware": bool(v.get("malware")),
                    "hosts": set(), "floor": 0})
                chk["floor"] = max(chk["floor"], total)
                if len(devices) < total:
                    e["capped"] = True
                for d in devices:
                    k = uk_scope.short(d.get("host"))
                    chk["hosts"].add(k)
                    prev = e["hosts"].get(k)
                    age = d.get("age_days") or 0
                    if prev is None or age > (prev["age_days"] or 0):
                        e["hosts"][k] = {"host": d.get("host"), "age_days": age,
                                         "since": d.get("since"), "vid": v["vid"]}

    results = []
    for c in cves:
        e = per[c]
        checks = []
        for chk in e["checks"].values():
            n = max(len(chk["hosts"]), chk["floor"])
            checks.append({k: chk[k] for k in ("vid", "title", "severity", "cvss",
                                                "exploited", "malware")}
                          | {"host_count": n, "at_least": n > len(chk["hosts"])})
        checks.sort(key=lambda x: -x["host_count"])
        hosts = sorted(e["hosts"].values(), key=lambda h: -(h["age_days"] or 0))
        # Aged and fresh overlap, so the true host total is the union -- exact
        # when nothing was capped, otherwise at least the biggest check's total.
        count = max([len(hosts)] + [x["host_count"] for x in checks])
        if not sources:
            state = "no_sweep"
        elif count:
            state = "reported"
        else:
            state = "not_in_sweep"
        results.append({"cve": c, "state": state, "host_count": count,
                        "at_least": e["capped"] or count > len(hosts),
                        "hosts": hosts[:HOST_LIST_CAP], "checks": checks})

    return {"source": "sweep", "results": results, "sources": sources, "missing": missing,
            "swept_at": min(sources.values()) if sources else None}


# -------------------------------------------------------------------- live

def _assets_with(s, api, cve) -> dict:
    """{asset id: host name} for every asset the console says has this CVE."""
    body = {"match": "all", "filters": [{"field": "cve", "operator": "is", "value": cve}]}
    found, page = {}, 0
    while page < 40:
        r = s.post(api + "/assets/search", params={"page": page, "size": 500}, json=body,
                   timeout=(10, 150))                     # TLS checked by the mounted adapter
        r.raise_for_status()
        j = r.json()
        for a in j.get("resources", []):
            found[a.get("id")] = a.get("hostName") or a.get("ip") or str(a.get("id"))
        if page >= j.get("page", {}).get("totalPages", 1) - 1:
            break
        page += 1
    return found


def _check_vulns(s, api, cve, get) -> list[str]:
    """The console vulnerability ids that test for this CVE (exact match)."""
    vids, page = [], 0
    while page < 10:
        r = get(s, api + "/vulnerability_checks", params={"search": cve, "size": 500, "page": page})
        r.raise_for_status()
        j = r.json()
        for c in j.get("resources", []):
            v = c.get("vulnerability")
            if v and v not in vids:
                vids.append(v)
        if page >= j.get("page", {}).get("totalPages", 1) - 1:
            break
        page += 1
    return vids


def _attribute(s, api, vids, in_scope_ids, get, meta) -> tuple[list, dict]:
    """Which checks fired on which of our hosts. Returns (checks, host id -> vids)."""
    real = vids[:MAX_ATTRIBUTION_CHECKS]

    def assets_of(vid):
        r = get(s, api + f"/vulnerabilities/{vid}/assets")
        return vid, set(r.json().get("resources", [])) if r.status_code == 200 else set()

    # 10 wide: each call is ~1-2 s and returns the check's whole host list. The
    # sweeps run 12 against the same console; Log4Shell (22 real checks) took
    # 12.5 s end to end at 6.
    with ThreadPoolExecutor(max_workers=10) as ex:
        hits = [(vid, ids & in_scope_ids) for vid, ids in ex.map(assets_of, real)]
    by_host: dict = {}
    checks = []
    for vid, ids in hits:
        if not ids:
            continue
        m = meta(s, api, vid)
        checks.append({"vid": vid, "title": m.get("title") or vid,
                       "severity": m.get("severity") or "", "cvss": m.get("cvss"),
                       "exploited": bool(m.get("exploited")), "malware": bool(m.get("malware")),
                       "host_count": len(ids), "at_least": False})
        for i in ids:
            by_host.setdefault(i, []).append(vid)
    checks.sort(key=lambda x: -x["host_count"])
    return checks, by_host


def live_lookup(cve: str, *, client=None) -> dict:
    """Ask the console now. `client` is (session, api base) -- injected by tests."""
    global _unreachable_until
    now = time.time()
    with _memo_lock:
        hit = _memo.get(cve)
        if hit and now - hit[0] < LIVE_TTL_S:
            return dict(hit[1], cached_s=round(now - hit[0]))
    if now < _unreachable_until:
        return {"cve": cve, "source": "live", "state": "unavailable",
                "reason": "The UK console is not reachable. Is the VPN connected?"}

    import rapid7_console as rc   # lazy: keyring and the pinned adapter load on first use

    if client is None and not rc.available("eu"):
        return {"cve": cve, "source": "live", "state": "unavailable",
                "reason": "The UK console is not configured on this machine."}
    with _CONSOLE_SLOTS:
        try:
            s, api = client or rc._client("eu")
            # The two searches are independent and are each 2-16 s depending on
            # the console's load, so they run side by side:
            # the wait is the slower of the two, not the sum.
            with ThreadPoolExecutor(max_workers=2) as ex:
                f_assets = ex.submit(_assets_with, s, api, cve)
                f_vids = ex.submit(_check_vulns, s, api, cve, rc._g)
                assets, all_vids = f_assets.result(), f_vids.result()
            # Pseudo-checks out before anything counts them: a CVE whose only
            # "check" is a distro's unaffected-list has no check that could
            # find it, and "Rapid7 has 3 checks" would claim otherwise.
            vids = [v for v in all_vids if not _PSEUDO_CHECK.search(v)]
            out = _out_of_region()
            in_scope = {i: h for i, h in assets.items() if uk_scope.short(h) not in out}
            checks, by_host = (_attribute(s, api, vids, set(in_scope), rc._g, rc._vuln_meta)
                               if in_scope else ([], {}))
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError):
            _unreachable_until = time.time() + UNREACHABLE_TTL_S
            return {"cve": cve, "source": "live", "state": "unavailable",
                    "reason": "The UK console is not reachable. Is the VPN connected?"}
        except requests.exceptions.HTTPError as exc:
            code = exc.response.status_code if exc.response is not None else "?"
            why = ("the console refused the credentials" if code in (401, 403)
                   else f"the console answered HTTP {code}")
            return {"cve": cve, "source": "live", "state": "error", "reason": why.capitalize() + "."}
        except requests.exceptions.RequestException as exc:
            return {"cve": cve, "source": "live", "state": "error",
                    "reason": f"Console request failed: {type(exc).__name__}."}

    hosts = sorted(({"host": h, "vids": by_host.get(i, [])} for i, h in in_scope.items()),
                   key=lambda x: uk_scope.short(x["host"]))
    state = "reported" if in_scope else ("not_found" if vids else "no_check")
    result = {
        "cve": cve, "source": "live", "state": state, "checked_at": time.time(),
        "host_count": len(in_scope), "at_least": False, "hosts": hosts[:HOST_LIST_CAP],
        "checks": checks, "check_count": len(vids),
        # Hosts the console has that the dashboard's scope excludes. Said, not
        # hidden: "not on our estate" and "nowhere at all" are different answers.
        "out_of_region": len(assets) - len(in_scope),
        "checks_partial": bool(in_scope) and len(vids) > MAX_ATTRIBUTION_CHECKS,
    }
    with _memo_lock:
        _memo[cve] = (time.time(), result)
    return result
