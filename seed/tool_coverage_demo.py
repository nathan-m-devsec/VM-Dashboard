"""Give the demo's other tools a fuller list of the fictional estate, so the
Coverage page's overlap has something to show. incident_demo.py puts only about
twenty machines in each.

    python -m seed.tool_coverage_demo

Demo data only: it refuses to run outside the home demo, and leaves any list
that is not the demo's own alone.
"""
from __future__ import annotations

import random

from app.config import HOME_DEMO, settings

DOMAIN = "Demo Windows Server estate"
ORG = "Acme Corporate UK - Workstations"


def _widen(cache, key: str, rows: list[dict], name) -> int:
    """The demo's own rows stay as they are; the rest are added."""
    with cache.write_lock(key) as got:
        if not got:
            return 0
        held = cache.load(key)[1] or ({"systems": []} if key == "manageengine" else [])
        listed = held["systems"] if key == "manageengine" else held
        have = {name(r) for r in listed}
        new = [r for r in rows if name(r) not in have]
        listed.extend(new)
        if key == "manageengine":
            held["summary"] = {"total": len(listed)}
        cache.save(key, held)
        return len(new)


def seed(cache) -> dict:
    at, fleet = cache.load("rapid7_assets")
    if not fleet or not all(a.get("synthetic") for a in fleet):
        raise SystemExit("The Rapid7 list here is not the demo's: nothing written.")
    rng = random.Random(5)
    pick = lambda rows, share: [r for r in rows if rng.random() < share]  # noqa: E731
    servers = [a for a in fleet if "Windows Server" in (a.get("os") or "")]
    linux = [a for a in fleet if "Red Hat" in (a.get("os") or "")]
    desks = [a for a in fleet if not a.get("os")]
    host = lambda r: r["hostname"]  # noqa: E731

    cs = [{"hostname": a["host_name"], "local_ip": a["ip"], "platform_name": "Linux" if a in linux else "Windows",
           "os_version": a.get("os") or "Windows 11", "last_seen": at, "status": "normal"}
          for a in pick(servers, .86) + pick(linux, .55) + pick(desks, .8)
          if not a["host_name"].startswith("demo-iis")]
    cs += [{"hostname": f"edi-uk-9{i:03}", "local_ip": f"198.51.100.{i + 10}", "platform_name": "Windows",
            "os_version": "Windows 11", "last_seen": at, "status": "normal"} for i in range(6)]
    me = [{"resource_id": f"demo-{i}", "fqdn": a["host_name"], "name": a["host_name"], "os": a["os"],
           "domain": DOMAIN, "platform": "Windows", "ip": a["ip"], "last_scan": at, "last_good_scan": at,
           "last_contact": at, "last_patched": at, "agent": "installed", "live": True, "kind": "server"}
          for i, a in enumerate(pick(servers, .78))]
    me += [{"resource_id": f"demo-x{i}", "fqdn": f"lds-uk-8{i:03}", "name": f"lds-uk-8{i:03}",
            "os": "Windows Server 2019", "domain": DOMAIN, "platform": "Windows", "ip": f"198.51.100.{i + 60}",
            "last_scan": at, "last_good_scan": at, "last_contact": at, "last_patched": at, "agent": "installed",
            "live": True, "kind": "server"} for i in range(3)]
    nj = [{"hostname": a["host_name"], "name": a["host_name"], "match_names": [a["host_name"]], "org": ORG,
           "last_contact": at} for a in pick(desks, .83)]
    fs = [{"hostname": a["host_name"], "asset_state": "In Use", "department": "Demo Workplace IT"}
          for a in pick(servers + desks, .72) + pick(linux, .4)]
    return {"crowdstrike_hosts": _widen(cache, "crowdstrike_hosts", cs, host),
            "manageengine": _widen(cache, "manageengine", me, lambda r: r["name"]),
            "ninja_devices": _widen(cache, "ninja_devices", nj, host),
            "freshservice_assets": _widen(cache, "freshservice_assets", fs, host)}


if __name__ == "__main__":
    if not HOME_DEMO or not settings.mock_inventory:
        raise SystemExit("This writes made-up machines: home demo only (EW_HOME_DEMO).")
    from app.jobs.inventory import _vm_modules

    print(seed(_vm_modules()[0]))
