"""
Refresh the local cache from the source APIs.

Run this on a schedule so the dashboard always has reasonably fresh data
without calling the APIs on every page load. You can also run it by hand.

Run:   python refresh_cache.py

Scheduling (so you get freshness without babysitting it):
  Windows - Task Scheduler:
    Program/script:  python
    Arguments:       refresh_cache.py
    Start in:        C:\\path\\to\\vm-dashboard-local
    Trigger:         e.g. every 6 hours
  macOS/Linux - cron (every 6 hours):
    0 */6 * * *  cd /path/to/vm-dashboard-local && python3 refresh_cache.py
"""

import sys
import cache
import trends
from rapid7_assets import fetch_assets
from ninja_patches import fetch_ninja_inventory


def refresh_rapid7():
    from rapid7_assets import INSTANCES, apply_region_correction
    _, ninja_devices = cache.load("ninja_devices")  # NinjaOne = authority for region
    combined = []
    for inst in INSTANCES:
        key = "rapid7_assets" if inst == "eu" else f"rapid7_assets_{inst}"
        print(f"Fetching Rapid7 assets ({inst.upper()})...")
        try:
            assets = fetch_assets(instance=inst)        # all pages
        except Exception as e:
            print(f"  {inst.upper()} skipped: {e}")     # e.g. no key set up yet
            continue
        n = apply_region_correction(assets, ninja_devices)  # fix mis-agented region tags via Ninja
        cache.save(key, assets)
        combined.extend(assets)
        print(f"  cached {len(assets)} {inst.upper()} assets ({n} region-corrected via Ninja)")
    trends.on_rapid7(combined)         # combined exposure trend across instances


def refresh_ninja():
    print("Fetching NinjaOne patch state + device inventory (EU)...")
    patches, devices = fetch_ninja_inventory()   # one device pull, both outputs
    trends.on_ninja(patches)           # first-seen enrichment + trend snapshot
    cache.save("ninja_patches", patches)
    fetched_at = cache.save("ninja_devices", devices)
    print(f"  cached {len(patches)} patch records and {len(devices)} devices at {fetched_at}")


def refresh_freshservice():
    import freshservice
    if not freshservice.available():
        print("Freshservice skipped: no creds (set_freshservice_key.py)"); return
    print("Fetching Freshservice asset states...")
    assets = freshservice.fetch_assets()
    cache.save("freshservice_assets", assets)
    print(f"  cached {len(assets)} Freshservice assets")


def refresh_manageengine():
    import manage_engine
    if not manage_engine.available():
        print("ManageEngine skipped: no creds (me_setup.py)"); return
    # Bulk endpoints only (rate-safe) — rollup + inventory + deployment cycles.
    print("Fetching ManageEngine (Patch Manager Plus) rollup + inventory + cycles...")
    rollup, devices, cycles, extra = manage_engine.fetch_manageengine()
    # Empty almost always means a throttled/failed pull — don't clobber good cache.
    if rollup:
        trends.on_manageengine(rollup, extra.get("records"))
        cache.save("manageengine_updates", rollup)
    if cycles:
        cache.save("manageengine_cycles", cycles)
    if devices:
        cache.save("manageengine_devices", devices)
    if extra.get("records"):
        cache.save("manageengine_patches", extra["records"])   # per-asset records (shared shape)
    if extra.get("fleet"):
        cache.save("manageengine_fleet", extra["fleet"])
        cache.save("manageengine_approval", extra["approval"])
    kept = [n for n, v in (("rollup", rollup), ("devices", devices), ("cycles", cycles)) if not v]
    print(f"  cached rollup={len(rollup)} devices={len(devices)} cycles={len(cycles)} "
          f"records={len(extra.get('records') or [])} crit={extra.get('approval',{}).get('critical_total')}"
          + (f"  (kept previous for empty: {', '.join(kept)} — likely rate-limited)" if kept else ""))


if __name__ == "__main__":
    ok = True
    # Each source refreshes independently so one failing doesn't block the other.
    for name, fn in (("Rapid7", refresh_rapid7), ("Ninja", refresh_ninja),
                     ("ManageEngine", refresh_manageengine), ("Freshservice", refresh_freshservice)):
        try:
            fn()
        except Exception as e:
            print(f"  {name} refresh failed: {e}")
            ok = False
    print("Done." if ok else "Done (with errors above).")
