"""A fictional Acme response exercise based on publicly reported NemesIIS."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256

from sqlalchemy import select

from app.config import HOME_DEMO, settings
from app.db import session_scope
from app.models import (Action, Asset, Confidence, Cve, Finding, Item, ItemCve, ItemDisposition,
                        Plane, Source, TrackedAnchor, TrackedEvent, TrackedNote)

CVE_ID = "CVE-2026-142748"
CASE_NAME = "NemesIIS · fictional Acme incident"
ADVISORY = f"https://msrc.microsoft.com/update-guide/vulnerability/{CVE_ID}"
REPORT = "https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/"
AUTHOR = "Acme Demo SOC"
PATCH_DAY = datetime(2026, 12, 8)
HOSTS = (
    ("demo-iis-01", "192.0.2.251", "Compromised · contained", "Product perimeter"),
    ("demo-iis-02", "192.0.2.252", "Vulnerable · investigating", "Product perimeter"),
    ("demo-iis-03", "192.0.2.253", "Patched · verified", "Product recovery"),
)
SUMMARY = ("Microsoft disclosed a critical vulnerability in classic ASP.NET on .NET Framework. "
           "Unit 42 reported active exploitation, including a ransomware incident. The three "
           "Acme hosts and their response actions are fictional.")
NOTES = (
    ("Demo incident DE-104 · demo-iis-01: EDR confirmed execution under the IIS service account. "
     "The response team isolated the host and retained evidence. Rebuild and rotate application secrets."),
    ("Demo incident DE-105 · demo-iis-02: the vulnerable component is present. The review has "
     "found no evidence of compromise so far. Restrict access, patch, and continue the investigation."),
    ("Demo change DE-106 · demo-iis-03: the December .NET Framework update is installed and "
     "a follow-up scan verified remediation. Keep telemetry monitoring in place."),
)


def _seed_case(session, now: datetime) -> None:
    if session.get(Cve, CVE_ID) is None:
        session.add(Cve(cve_id=CVE_ID, published_at=PATCH_DAY, cvss_score=9.8,
                        cvss_source="CERT-EU", vendor="Microsoft", product=".NET Framework",
                        origin="Microsoft Security Response Center", advisory_url=ADVISORY,
                        description="Critical remote code execution in classic ASP.NET on .NET Framework."))

    source = session.scalar(select(Source).where(Source.name == "Acme demo exercise"))
    if source is None:
        source = Source(name="Acme demo exercise", lane="situational", kind="json", url=REPORT,
                        enabled=False, last_item_count=1)
        session.add(source)
        session.flush()
    item = session.scalar(select(Item).where(Item.source_id == source.id, Item.external_id == CVE_ID))
    if item is None:
        item = Item(source_id=source.id, external_id=CVE_ID, title=CASE_NAME, summary=SUMMARY,
                    url=REPORT, published_at=now, cve_id=CVE_ID,
                    content_hash=sha256(SUMMARY.encode()).hexdigest())
        session.add(item)
        session.flush()
        session.add(ItemCve(item_id=item.id, cve_id=CVE_ID))
        session.add(ItemDisposition(item_id=item.id, lane="situational", disposition="filed",
                                    reason="Fictional Acme incident based on a public advisory.", score=1))

    event = session.scalar(select(TrackedEvent).where(TrackedEvent.name == CASE_NAME))
    if event is None:
        event = TrackedEvent(name=CASE_NAME, status="action", created_by=AUTHOR,
                             created_at=now - timedelta(days=3), last_development_at=now)
        session.add(event)
        session.flush()
        session.add_all(TrackedAnchor(event_id=event.id, kind=kind, value=value, added_by=AUTHOR)
                        for kind, value in (("cve", CVE_ID), ("alias", "NemesIIS")))
        for days, note in zip((2, 1, 0), NOTES):
            session.add(TrackedNote(event_id=event.id, text=note, created_by=AUTHOR,
                                    created_by_key="demo:soc", created_at=now - timedelta(days=days)))

    for hostname, ip, _status, site in HOSTS:
        if session.scalar(select(Asset.id).where(Asset.hostname == hostname)) is None:
            for product, version in (("Windows Server", "2022"), (".NET Framework", "4.8")):
                session.add(Asset(hostname=hostname, ip_address=ip, site=site, plane=Plane.PRODUCT.value,
                                  vendor="Microsoft", product=product, version=version,
                                  source_system="mock:incident", agent_present=True,
                                  credentialed_scan=True, last_scanned_at=now,
                                  os_release="Windows Server 2022"))

    finding = session.scalar(select(Finding).where(Finding.cve_id == CVE_ID,
                                                   Finding.plane == Plane.PRODUCT.value))
    if finding is None:
        finding = Finding(cve_id=CVE_ID, plane=Plane.PRODUCT.value)
        session.add(finding)
    finding.confidence = Confidence.VULNERABLE.value
    finding.asset_count = 2
    finding.score = 100
    finding.why = "Fictional exercise: one compromised host contained and one vulnerable host being investigated."
    finding.recommended_action = "Keep demo-iis-01 isolated. Restrict and patch demo-iis-02. Validate both before release."
    finding.owner_team = "Product Security"
    finding.evidence = {"synthetic": True, "product_line": "Microsoft ASP.NET on IIS"}
    session.flush()
    title = "Demo P1 · NemesIIS containment and patch verification"
    if session.scalar(select(Action.id).where(Action.title == title)) is None:
        session.add(Action(finding_id=finding.id, priority="P1", title=title,
                           detail=finding.recommended_action, owner=finding.owner_team))


def _sample(cache, key: str, payload, *, replace_demo=None) -> None:
    with cache.write_lock(key) as acquired:
        if not acquired:
            return
        if cache.stat(key)[1]:
            if replace_demo is None or not replace_demo(cache.load(key)[1] or {}):
                return
        cache.save(key, payload)


def _exposure_samples(cache, trends, now: datetime) -> tuple[list[dict], list[dict]]:
    with cache.refresh_lock("rapid7_assets") as acquired:
        if not acquired:
            raise RuntimeError("The demo inventory cache is being updated. Retry the incident seed.")
        _, base = cache.load("rapid7_assets")
        names = {host for host, *_ in HOSTS}
        base = [row for row in base or [] if row.get("host_name") not in names]
        assessed = now.replace(tzinfo=timezone.utc).isoformat()
        cases = [
            {"host_name": name, "ip": ip, "site": site, "location": [site], "owner": "Product Security",
             "os": "Windows Server 2022", "os_name": "Windows Server 2022", "os_type": "server",
             "os_family": "Windows", "plane": "product", "region": "UK & Ireland", "instance": "eu",
             "rapid7_id": 6100 + i, "has_agent": i != 1, "last_assessed": assessed, "synthetic": True,
             "critical_vulns": int(i < 2), "severe_vulns": 0, "moderate_vulns": 0,
             "total_vulns": int(i < 2), "exploits": int(i < 2), "malware_kits": 0,
             "risk_score": (980000, 730000, 0)[i], "demo_status": status}
            for i, (name, ip, status, site) in enumerate(HOSTS)
        ]
        fleet = base + cases
        cache.save("rapid7_assets", fleet)

    day = now.date()
    _, previous = cache.load("history")
    history = {point["date"]: point for point in previous or []}
    for days, sample_cases in ((4, cases[:2]), (2, cases), (0, cases)):
        at = (day - timedelta(days=days)).isoformat()
        snapshot = base + sample_cases
        trends.record_hosts(snapshot, day=at)
        point = history.setdefault(at, {"date": at})
        point["rapid7"] = trends._r7_agg(snapshot)
        point.setdefault("ninja", {"missed": 6 - days, "failed": 3, "to_raise": 2, "critical": 0})
    cache.save("history", [history[at] for at in sorted(history)])
    return fleet, cases


def _scan_samples(cache, cases: list[dict], scanned: int, now: datetime) -> None:
    vid = "demo-nemesiis"
    devices = [{"host": a["host_name"], "age_days": 3, "since": (now - timedelta(days=3)).isoformat()}
               for a in cases[:2]]
    issue = {"vid": vid, "title": "NemesIIS · fictional ASP.NET exposure", "severity": "Critical",
             "cvss": 9.8, "cve": [CVE_ID], "device_count": len(devices), "devices": devices,
             "max_age_days": 3, "exploits": 1, "synthetic": True}
    overdue = {"vid": "demo-deferred-update", "title": "Demo application update overdue",
               "severity": "Severe", "cve": [], "device_count": 1, "oldest_age_days": 62,
               "devices": [{**devices[1], "age_days": 62,
                            "since": (now - timedelta(days=62)).isoformat()}], "synthetic": True}
    _sample(cache, "rapid7_aged_eu", {"vulns": [overdue], "scanned_assets": scanned, "aged_vuln_count": 1})
    _sample(cache, "rapid7_fresh_eu", {"vulns": [issue], "scanned_assets": scanned,
                                     "max_age_days": 14, "fresh_vuln_count": 1})
    _sample(cache, "rapid7_pt_eu", {"vulns": [issue], "scanned_assets": scanned, "recent_vuln_count": 1,
                                  "window_start": PATCH_DAY.date().isoformat(),
                                  "pt_dates": [PATCH_DAY.date().isoformat()]})
    solution = {"id": "demo-dotnet-update", "summary": "Apply the December .NET Framework update",
                "url": ADVISORY, "fix": "Verify the update with a new scan after the system restarts."}
    _sample(cache, "rapid7_solutions_eu", {"vid_rollups": {vid: [solution["id"]]},
                                         "rollups": {solution["id"]: solution}})

    drawer = {}
    for i, asset in enumerate(cases):
        finding = {"id": vid, "vid": vid, "title": issue["title"], "severity": "Critical",
                   "cves": [CVE_ID], "cve": [CVE_ID], "cvss": 9.8,
                   "product": "ASP.NET on .NET Framework", "fix": solution["summary"],
                   "validation": "Fictional scanner finding", "solutions": [solution]}
        asset_id = str(asset["rapid7_id"])
        drawer[asset_id] = {"hostname": asset["host_name"], "host": asset["host_name"],
                            "vulns": [finding] if i < 2 else [], "fetched_at": now.isoformat(),
                            "console_kind": "demo", "note": asset["demo_status"], "synthetic": True}
        cache.ttl_save(f"asset_vulns:eu:{asset_id}", drawer[asset_id])
    _sample(cache, "demo_asset_vulns", drawer)


def _coverage_samples(cache, fleet: list[dict], cases: list[dict], now: datetime) -> None:
    sampled_at = now.replace(tzinfo=timezone.utc).isoformat()
    representative = [a for a in fleet if "Windows" in (a.get("os") or "") and a not in cases][:18]
    endpoints = [a for a in fleet if not a.get("os") and (a.get("site") or "").endswith("Offices")][:18]
    example_assets = representative + cases
    _sample(cache, "freshservice_assets", [
        {"hostname": a["host_name"], "asset_state": "In Use", "department": "Product Security"}
        for a in example_assets
    ])
    _sample(cache, "crowdstrike_hosts", [
        {"hostname": a["host_name"], "local_ip": a["ip"], "platform_name": "Windows",
         "os_version": a["os"], "last_seen": sampled_at, "status": "contained" if a is cases[0] else "normal"}
        for a in example_assets if a is not cases[1]
    ])
    _sample(cache, "crowdstrike_discover", {"unmanaged": [{"hostname": cases[1]["host_name"],
                                                          "ip": cases[1]["ip"], "last_seen": sampled_at}]})
    _sample(cache, "crowdstrike_intel", {
        "actors": [{"name": "Demo actor · Copper Lantern", "last_activity": sampled_at, "active": True,
                    "kind": "Fictional example", "motivations": ["Financial"], "origins": [],
                    "home": ["United Kingdom", "Ireland"], "industries": ["Education"],
                    "near": ["Education"], "synthetic": True}],
        "reports": [],
    })

    systems = [
        {"resource_id": str(a["rapid7_id"]), "fqdn": a["host_name"], "name": a["host_name"],
         "os": a["os"], "domain": "Demo Windows Server estate", "platform": "Windows",
         "ip": a["ip"], "last_scan": sampled_at, "last_good_scan": sampled_at,
         "last_contact": sampled_at, "last_patched": sampled_at if a is cases[2] else None,
         "agent": "installed", "live": a is not cases[0], "kind": "server"}
        for a in cases
    ]
    patches = {system["resource_id"]: [] for system in systems}
    for system, status in zip(systems, ("failed", "missing")):
        patches[system["resource_id"]].append(
            {"id": "demo-dotnet-update", "name": "December .NET Framework security update",
             "type": "Security Updates", "counted": True, "severity": "critical", "status": status,
             "released": PATCH_DAY.replace(tzinfo=timezone.utc).isoformat(),
             "error": "Demo: device isolated" if status == "failed" else None}
        )
    _sample(cache, "manageengine", {"systems": systems, "summary": {"total": len(systems)}, "deployments": []},
            replace_demo=lambda data: bool(data.get("systems")) and all(
                row.get("domain") == "Demo Windows Server estate" for row in data["systems"]))
    _sample(cache, "manageengine_patches", patches)

    _sample(cache, "ninja_devices", [
        {"hostname": a["host_name"], "name": a["host_name"], "match_names": [a["host_name"]],
         "org": "Acme Corporate UK - Workstations", "last_contact": sampled_at}
        for a in endpoints
    ], replace_demo=lambda rows: bool(rows) and all(
        row.get("org") == "Acme Corporate UK - Workstations" for row in rows))
    _sample(cache, "ninja_patches", [
        {"asset": a["host_name"], "source": "ninjaone", "os": "Windows 11", "dept": "Demo Workplace IT",
         "patch": "Demo workstation security update", "status": "failed" if i % 3 == 0 else "missed",
         "age": 8 + i, "days_outstanding": 8 + i, "first_seen": (now - timedelta(days=8 + i)).date().isoformat(),
         "last_seen": 1, "error": "Demo: installation was interrupted" if i % 3 == 0 else None}
        for i, a in enumerate(endpoints[:9])
    ], replace_demo=lambda rows: bool(rows) and all(row.get("dept") == "Demo Workplace IT" for row in rows))
    seen_at = now.replace(tzinfo=timezone.utc).timestamp()
    _sample(cache, "ninja_cycles", {
        "policies": [{"id": "demo-workstations", "name": "Demo workstation ring", "kind": "live",
                      "node_class": "WINDOWS_WORKSTATION", "schedule": None, "usual": None}],
        "devices": [{"name": a["host_name"], "policy_id": "demo-workstations",
                     "node_class": "WINDOWS_WORKSTATION", "days": [now.date().isoformat()] if i % 3 else [],
                     "last_install": seen_at if i % 3 else None, "last_contact": seen_at,
                     "override": False, "offline": False} for i, a in enumerate(endpoints)],
    }, replace_demo=lambda data: bool(data.get("devices")) and all(
        row.get("policy_id") == "demo-workstations" for row in data["devices"]))


def seed_caches(cache, trends, now: datetime) -> None:
    fleet, cases = _exposure_samples(cache, trends, now)
    _scan_samples(cache, cases, len(fleet), now)
    _coverage_samples(cache, fleet, cases, now)
    _package_samples(cache, now)


def _package_samples(cache, now: datetime) -> None:
    project = "demo-web-portal"
    package = "acme-demo-portal-widget"
    scan_at = now.replace(tzinfo=timezone.utc).isoformat()
    scope_note = "Synthetic dependency inventory from the Acme exercise."
    package_names = [(package, "1.2.0"), ("acme-demo-log-adapter", "2.0.1"),
                     ("acme-demo-ui-utils", "3.1.0"), ("plasmite", "0.0.0-demo")]
    _sample(cache, "checkmarx_packages", {
        "packages": [{"packageName": name, "packageVersion": version, "version": version,
                      "packageRepository": "npm", "repository": "npm", "projectName": project,
                      "scanDate": scan_at, "relation": "Direct", "usage": "Used"} for name, version in package_names],
        "total": len(package_names), "projects": 1, "project_last_scan": {project: scan_at},
        "malware_detection_licensed": False, "scope_note": scope_note,
    }, replace_demo=lambda data: data.get("scope_note") == scope_note)
    _sample(cache, "osv_malicious", {
        "synthetic": True, "versions_checked": len(package_names) - 1, "inventory_rows": len(package_names),
        "unevaluated_count": 1, "unevaluated": [{"reason": "illustrative inventory version"}],
        "version_specific": 1, "package_level": 0, "malicious_versions": 1,
        "hits": [{"name": package, "version": "1.2.0", "repository": "npm", "ecosystem": "npm",
                  "osv_ids": ["DEMO-MAL-001"], "url": "/tracked", "direct": True,
                  "match_basis": "exact", "oldest_scan": scan_at, "affected": ["1.2.0"],
                  "projects": [project], "project_count": 1, "relation": "Direct", "usage": "Used"}],
    }, replace_demo=lambda data: data.get("synthetic") is True)


def seed() -> None:
    if not HOME_DEMO or not settings.mock_inventory:
        raise SystemExit("Load this incident only in the private home demo.")

    from app.core import tracked_events
    from app.jobs.inventory import _vm_modules
    from seed.mock_assets import seed_home_inventory

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    seed_home_inventory()
    cache, _rapid7, trends, _scope = _vm_modules()
    with session_scope() as session:
        _seed_case(session, now)
        session.flush()
        progress = tracked_events.run(session, use_ai=False)
        if progress.get("problem"):
            raise RuntimeError(progress["problem"])

    seed_caches(cache, trends, now)
    print("Loaded the fictional Acme NemesIIS incident and sample integration data.")


if __name__ == "__main__":
    seed()
