"""
Rapid7 InsightVM (EU) - asset reader
====================================

Pulls asset-level exposure data from the EU InsightVM Cloud API v4 and
normalises it into a clean shape the dashboard can use.

This is the EXPOSURE / IDENTITY lane, NOT patch state:
  - Rapid7 tells you how exposed an asset is (vuln counts, risk score) and
    when it was last assessed. It does NOT tell you pending-reboot / missed /
    failed patch state - those come from Ninja RMM and ManageEngine.
  - The per-CVE list comes from the /vulnerabilities endpoint, not this one.

Security:
  - The API key is read from your OS keychain via `keyring`, never hardcoded,
    never in a file, never in shell history. Store it once (hidden prompt):
        keyring set rapid7 api_key
    (Use your admin key for now to dry-run; replace it with the dedicated
     read-only key before this becomes permanent - just run that command again.)
  - Read-only: this issues search/read calls only; it changes nothing in Rapid7.

Setup:  python3 -m pip install requests keyring
Run:    python3 rapid7_assets.py
"""

import sys
import re

try:
    import keyring
    import requests
except ImportError:
    sys.exit("Missing libraries. Run:  python3 -m pip install requests keyring")

# Two InsightVM cloud instances — same v4 API, different region + key. The EU
# instance covers EMEA assets; the US instance covers Americas. Ninja
# is global, so both feed one merged exposure picture (each asset tagged below).
INSTANCES = {
    "eu": {"base": "https://eu.api.insight.rapid7.com", "service": "rapid7",    "region": "EMEA"},
    "us": {"base": "https://us.api.insight.rapid7.com", "service": "rapid7_us", "region": "Americas"},
}
DEFAULT_INSTANCE = "eu"
PAGE_SIZE = 500                                      # max 500 per page


def _assets_url(instance):
    return f"{INSTANCES[instance]['base']}/vm/v4/integration/assets"


def _vulns_url(instance):
    return f"{INSTANCES[instance]['base']}/vm/v4/integration/vulnerabilities"


# NinjaOne is the authority for which region an asset really belongs to (its org
# encodes the country: "Acme Corporate <CC> - ..."). We use it to correct Rapid7's
# region, because an asset can carry the wrong region's agent (e.g. a US/CA box
# with the EU agent reports into the EU instance). `instance` stays the raw source.
_CC2REGION = {"UK": "EMEA", "US": "Americas"}


def _org_region(org):
    m = re.search(r"Acme Corporate\s+([A-Za-z]{2})", org or "")
    return _CC2REGION.get(m.group(1).upper()) if m else None


def _short_host(name):
    return str(name or "").split(".")[0].strip().lower()


def apply_region_correction(assets, ninja_devices):
    """Override each asset's `region` from NinjaOne where it matches a Ninja device
    by hostname (Ninja is accurate per-country). Sets `region_corrected` when changed.
    Returns the count corrected. Assets not in Ninja keep their instance-derived region."""
    nmap = {}
    for d in (ninja_devices or []):
        r = _org_region(d.get("org"))
        if not r:
            continue
        for m in (d.get("match_names") or [_short_host(d.get("name"))]):
            if m:
                nmap[m] = r
    corrected = 0
    for a in assets:
        true_region = nmap.get(_short_host(a.get("host_name")))
        a["region_corrected"] = False
        if true_region and true_region != a.get("region"):
            a["region"] = true_region
            a["region_corrected"] = True
            corrected += 1
    return corrected


def get_key(instance=DEFAULT_INSTANCE):
    """Read an instance's key from the OS keychain. Raises (not exits) when absent,
    so a caller refreshing all instances can skip one that isn't set up yet."""
    service = INSTANCES[instance]["service"]
    key = keyring.get_password(service, "api_key")
    if not key:
        raise RuntimeError(f"No Rapid7 {instance.upper()} key. Store it with:  keyring set {service} api_key")
    return key.strip()


def _tag(tags, tag_type):
    """First tag name of a given type (e.g. OWNER, CRITICALITY)."""
    for t in tags or []:
        if t.get("type") == tag_type:
            return t.get("name")
    return None


def _tags(tags, tag_type):
    """All tag names of a given type (e.g. multiple LOCATION tags)."""
    return [t.get("name") for t in (tags or []) if t.get("type") == tag_type]


def normalise(asset, instance=DEFAULT_INSTANCE):
    """Map a raw Rapid7 asset into the fields the dashboard cares about."""
    tags = asset.get("tags", [])
    ids = asset.get("unique_identifiers", [])
    id_sources = [i.get("source") for i in ids]
    return {
        "instance": instance,                       # "eu" | "us" — which Rapid7 tenant
        "region": INSTANCES[instance]["region"],    # human label, e.g. "EMEA"
        "host_name": asset.get("host_name"),
        "ip": asset.get("ip"),
        "os": asset.get("os_name") or asset.get("os_description"),
        "os_name": asset.get("os_name"),
        "os_family": asset.get("os_family"),
        "os_type": asset.get("os_type"),
        # Rapid7's freshness signal - when it last assessed this asset:
        "last_assessed": asset.get("last_assessed_for_vulnerabilities"),
        # Exposure summary (NOT patch state):
        "critical_vulns": asset.get("critical_vulnerabilities", 0),
        "severe_vulns": asset.get("severe_vulnerabilities", 0),
        "moderate_vulns": asset.get("moderate_vulnerabilities", 0),
        "total_vulns": asset.get("total_vulnerabilities", 0),
        "exploits": asset.get("exploits", 0),
        "malware_kits": asset.get("malware_kits", 0),
        "risk_score": round(asset.get("risk_score", 0)),
        # Context straight from Rapid7 tags:
        "owner": _tag(tags, "OWNER"),               # e.g. "CaTS"
        "criticality": _tag(tags, "CRITICALITY"),   # e.g. "Medium"
        # LOCATION tags where present (EU); fall back to SITE tags (the US tenant
        # tags by SITE, not LOCATION) so the column/filter isn't empty for US.
        "location": _tags(tags, "LOCATION") or _tags(tags, "SITE"),
        "site": _tag(tags, "SITE"),
        # Identity keys - used to match this asset in Ninja / ManageEngine:
        "rapid7_id": asset.get("id"),
        "identifiers": ids,
        "id_sources": id_sources,
        # Does Rapid7 see an Insight/R7 agent on this box, or is it scan-only?
        "has_agent": any(s in ("R7 Agent", "Endpoint Agent") for s in id_sources),
    }


def fetch_assets(instance=DEFAULT_INSTANCE, size=PAGE_SIZE, max_pages=None):
    """Fetch and normalise one instance's assets, following pagination. Read-only.

    instance:  "eu" | "us" — which Rapid7 tenant to pull from.
    size:      records per page (max 500).
    max_pages: stop after this many pages (None = all). Use a small number
               while testing so you don't pull all 1500+ assets every run.
    """
    headers = {"X-Api-Key": get_key(instance), "Content-Type": "application/json"}
    url = _assets_url(instance)
    results, page = [], 0
    while True:
        resp = requests.post(
            url,
            headers=headers,
            params={"page": page, "size": size},
            json={},                      # empty filter = all assets
            timeout=30,
        )
        resp.raise_for_status()
        body = resp.json()
        results.extend(normalise(a, instance) for a in body.get("data", []))
        total_pages = body.get("metadata", {}).get("totalPages", 1)
        page += 1
        if page >= total_pages or (max_pages and page >= max_pages):
            break
    return results


def _post(url, headers, params, body):
    resp = requests.post(url, headers=headers, params=params, json=body, timeout=45)
    resp.raise_for_status()
    return resp.json()


def _strip_html(s):
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", str(s))
    return re.sub(r"\s+", " ", s).strip()


def _extract_fix(v):
    """Find remediation text across the field names Rapid7 may use."""
    for key in ("solution", "solutions", "remediation", "fix", "recommendation",
                "nexpose_solution", "solution_summary", "remediation_steps"):
        val = v.get(key)
        if not val:
            continue
        if isinstance(val, str):
            return _strip_html(val)
        if isinstance(val, dict):
            return _strip_html(val.get("summary") or val.get("steps") or val.get("text") or val.get("remediation") or "")
        if isinstance(val, list) and val:
            first = val[0]
            if isinstance(first, str):
                return _strip_html(first)
            if isinstance(first, dict):
                return _strip_html(first.get("summary") or first.get("steps") or first.get("text") or first.get("remediation") or "")
    return ""


def normalise_vuln(v):
    """Defensive mapping of one Rapid7 vulnerability detail record."""
    cves = v.get("cves") or v.get("cve") or []
    if isinstance(cves, str):
        cves = [c.strip() for c in cves.split(",") if c.strip()]
    refs = v.get("references") or v.get("links") or []
    link = ""
    if isinstance(refs, list):
        for r in refs:
            if isinstance(r, dict) and r.get("href"):
                link = r["href"]; break
            if isinstance(r, str) and r.startswith("http"):
                link = r; break
    return {
        "id": v.get("id"),
        "title": v.get("title") or v.get("nexpose_id") or v.get("id"),
        "severity": v.get("severity"),
        "cvss": v.get("cvss_v3_score") or v.get("cvss_score") or v.get("cvss_v2_score"),
        "risk": round(v["risk_score"]) if v.get("risk_score") is not None else None,
        "cves": cves,
        "exploited": bool(v.get("exploits")),
        "malware": bool(v.get("malware_kits")),
        "description": _strip_html(v.get("description") or "")[:400],
        "link": link,
        "fix": _extract_fix(v),     # empty on cloud v4 (no solution field) - kept for other sources
    }


def _asset_vuln_ids(asset, cap):
    """Auto-detect the per-asset vulnerability id list on an asset record,
    whatever the field happens to be called."""
    for val in asset.values():
        if not isinstance(val, list) or not val:
            continue
        if all(isinstance(x, str) for x in val) and any(("cve" in x.lower() or "-" in x) for x in val[:5]):
            return list(dict.fromkeys(val))[:cap]
        if all(isinstance(x, dict) for x in val):
            ids = [x.get("id") or x.get("vulnerability_id") or x.get("vulnerabilityId") for x in val]
            ids = [i for i in ids if i]
            if ids and any("cve" in str(i).lower() for i in ids[:5]):
                return list(dict.fromkeys(ids))[:cap]
    return []


def _lookup_vulns(vulns_url, headers, ids):
    """Look up full detail for a set of vulnerability ids (chunked). The
    vulnerability.id filter DOES scope on the vulnerabilities endpoint."""
    out = []
    for i in range(0, len(ids), 60):
        chunk = ids[i:i + 60]
        quoted = ",".join(f"'{x}'" for x in chunk)
        for expr in (f"vulnerability.id IN [{quoted}]", f"id IN [{quoted}]"):
            try:
                body = _post(vulns_url, headers, {"page": 0, "size": len(chunk)}, {"vulnerability": expr})
            except requests.exceptions.HTTPError:
                continue
            if body.get("data"):
                out.extend(body["data"]); break
    return out


def fetch_asset_vulnerabilities(asset_id=None, host_name=None, ip=None, cap=200, instance=DEFAULT_INSTANCE):
    """Live, read-only: one asset's vulnerabilities (worst-first) for triage.

    instance: which Rapid7 tenant the asset belongs to ("eu" | "us") — must match,
              or the asset won't be found.

    Two-step (the only path that scopes on cloud v4):
      1) fetch the asset record and auto-detect its finding-id list
      2) look those ids up on the vulnerabilities endpoint (id filter works)
    The vulnerabilities endpoint's `asset` filter is ignored by the API, so we
    must go via the asset's own id list. Capped for on-demand performance.
    """
    headers = {"X-Api-Key": get_key(instance), "Content-Type": "application/json"}
    assets_url, vulns_url = _assets_url(instance), _vulns_url(instance)

    asset, attempts = None, []
    if host_name: attempts.append(f"asset.name = '{host_name}'")
    if ip: attempts.append(f"asset.ip = '{ip}'")
    if asset_id: attempts.append(f"asset.id = '{asset_id}'")
    for flt in attempts:
        try:
            body = _post(assets_url, headers, {"page": 0, "size": 1}, {"asset": flt})
        except requests.exceptions.HTTPError:
            continue
        data = body.get("data", [])
        if data:
            asset = data[0]; break
    if not asset:
        return {"vulns": [], "note": "Couldn't find this asset by name, IP, or id."}

    new_ids = [i for i in (asset.get("new") or []) if isinstance(i, str)]
    rem_ids = [i for i in (asset.get("remediated") or []) if isinstance(i, str)]

    # Cloud v4 carries no full per-asset finding list - only newly-detected and
    # remediated deltas. Show the newly-detected ones (worst-first) when present.
    if new_ids:
        vulns = [normalise_vuln(v) for v in _lookup_vulns(vulns_url, headers, new_ids[:cap])]
        vulns.sort(key=lambda x: x.get("cvss") or 0, reverse=True)
        return {"vulns": vulns, "kind": "delta",
                "new_count": len(new_ids), "remediated_count": len(rem_ids),
                "note": "Rapid7's cloud API only returns per-asset deltas, so this is the "
                        "newly-detected set - not the full list. Full per-CVE triage and "
                        "remediation need the InsightVM Console (v3) API."}

    return {"vulns": [], "kind": "none",
            "note": "Rapid7's cloud API gives per-asset data as counts plus newly-detected / "
                    "remediated deltas (both empty for this asset right now) - it carries no "
                    "full finding list and no remediation text. Full per-CVE triage needs the "
                    "InsightVM Console (v3) API, or AI to suggest fixes for known CVEs."}


if __name__ == "__main__":
    # Quick test: pull just the first small page so it's fast, then show a sample.
    try:
        assets = fetch_assets(size=5, max_pages=1)
    except RuntimeError as e:
        sys.exit(str(e))
    except requests.exceptions.HTTPError as e:
        sys.exit(f"Rapid7 returned an error: {e.response.status_code} {e.response.reason}")
    except requests.exceptions.RequestException as e:
        sys.exit(f"Could not reach Rapid7: {e}")

    print(f"Pulled and normalised {len(assets)} asset(s) from the first page.\n")
    for a in assets[:3]:
        print(f"  {a['host_name'] or a['rapid7_id']}")
        print(f"    OS:         {a['os']}")
        print(f"    Last seen:  {a['last_assessed']}")
        print(f"    Exposure:   {a['critical_vulns']} crit / {a['severe_vulns']} severe "
              f"/ {a['total_vulns']} total   (risk {a['risk_score']})")
        print(f"    Owner/crit: {a['owner']} / {a['criticality']}")
        print(f"    Location:   {', '.join(a['location']) if a['location'] else '-'}")
        print(f"    ID sources: {[i.get('source') for i in a['identifiers']]}")
        print()
