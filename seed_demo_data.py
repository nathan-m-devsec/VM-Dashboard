"""
Demo-data seeder — populates the local cache with a realistic FAKE estate
==========================================================================

For running the dashboard without any API credentials (portfolio / demo mode):

    python seed_demo_data.py
    python app.py            ->  http://127.0.0.1:8000

Generates a coherent fictional company ("Acme Group") across all four sources,
cross-linked so every view has something real to show:

  - NinjaOne     : ~70 IT Ops endpoints + per-asset patch records (missed /
                   failed / pending-reboot, incl. raise-worthy aged failures)
  - ManageEngine : ~60 ServerOps servers, per-asset records, per-patch rollup,
                   deployment cycles, fleet state + approval summary
  - Rapid7       : ~180 assets across two regions (endpoints + servers + a few
                   deliberate coverage gaps), risk scores and finding counts
  - Freshservice : asset states incl. a couple of Retired cleanup candidates
  - 30 days of trend history + example annotations

Everything is deterministic (seeded RNG) and dated relative to today, so the
demo always looks freshly refreshed. No network calls; writes only to cache/.
"""

import random
import time
import datetime

import cache
import trends
from rapid7_console import _pt_cycles

random.seed(42)
NOW = time.time()
TODAY = datetime.date.today()

DEPTS = ["Finance", "Engineering", "HR", "Sales", "Marketing", "Support"]
OWNERS = ["jsmith", "mchen", "apatel", "kbrown", "ldiaz", "tnguyen", "rwilson", "efoster"]
WIN_END = ["Windows 11 24H2", "Windows 11 23H2", "Windows 10 22H2"]
WIN_SRV = ["Windows Server 2022 Standard", "Windows Server 2019 Standard", "Windows Server 2016 Datacenter"]
LNX = ["Ubuntu Linux 22.04", "Red Hat Enterprise Linux 9", "Debian 12"]

def iso_days_ago(d):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=d)).isoformat()

def mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

def ip(subnet):
    return f"{subnet}.{random.randint(2,250)}"

# ---------------------------------------------------------------- fleets ----
def endpoint_name(i):
    dept = DEPTS[i % len(DEPTS)]
    kind = "LT" if i % 3 == 0 else "WS"
    return f"{kind}-{dept[:3].upper()}-{i:02d}", dept

NINJA_DEVICES, NINJA_PATCHES = [], []
endpoint_hosts = []
for i in range(1, 71):
    name, dept = endpoint_name(i)
    endpoint_hosts.append(name)
    offline = random.random() < 0.06
    last_seen = random.choice([0, 0, 0, 1, 1, 2, 3]) if not offline else random.randint(8, 45)
    needs_reboot = random.random() < 0.12
    cc = "US" if i % 4 == 0 else "UK"          # a quarter of the endpoint fleet is US
    NINJA_DEVICES.append({
        "name": name, "dns": f"{name}.corp.acme.example",
        "match_names": [name.lower()], "macs": [mac()],
        "owner": f"ACME\\\\{random.choice(OWNERS)}", "os": random.choice(WIN_END),
        "node_class": "WINDOWS_WORKSTATION",
        "last_boot": int(NOW - random.randint(4, 500) * 3600),
        "last_contact": int(NOW - last_seen * 86400),
        "last_seen": last_seen, "needs_reboot": needs_reboot,
        "offline": offline, "org": f"Acme Corporate {cc} - Endpoints",
    })

def ninja_rec(dv, patch, sev, status, days_out, ptype="Security Updates", error=""):
    r = {"asset": dv["name"], "os": dv["os"], "dept": dv["org"].split(" - ")[0],
         "patch": patch, "cve": "", "sev": sev, "status": status, "type": ptype,
         "age": max(0, days_out - random.randint(0, 3)), "last_seen": dv["last_seen"],
         "offline": dv["offline"], "error": error, "source": "ninjaone"}
    r["first_seen"] = (TODAY - datetime.timedelta(days=days_out)).isoformat()
    r["days_outstanding"] = days_out
    return r

# Recent + older Windows cumulative updates (public KB numbers, fictional spread)
CUR = TODAY.replace(day=1)
def month_kb(offset_months, kb):
    m = CUR
    for _ in range(offset_months):
        m = (m - datetime.timedelta(days=1)).replace(day=1)
    return f"{m.strftime('%Y-%m')} Cumulative Update for Windows 11 ({kb})", kb

WU_ERRORS = ["0x800f0831 - CBS_E_STORE_CORRUPTION", "0x80070643 - install failure",
             "0x800705b4 - timeout", "0x80240034 - download failed"]
cum_this, _ = month_kb(0, "KB5044284")
cum_last, _ = month_kb(1, "KB5041585")
THIRD = [("Google Chrome 126 (enterprise MSI)", "high"), ("7-Zip 24.08 (x64)", "high"),
         ("Notepad++ 8.7.1", "medium"), ("Zoom Workplace 6.1", "medium"), ("Oracle Java 8u421", "high")]

for dv in NINJA_DEVICES:
    if dv["needs_reboot"]:
        r = ninja_rec(dv, "OS update — will force-restart", "", "reboot", 0, "Reboot")
        r["age"] = random.randint(1, 18)
        r["reboot_cause"] = "os_update"
        r["reboot_updates"] = [{"kb": "KB5044284", "name": cum_this, "installed_at": int(NOW - r["age"] * 86400), "age_h": r["age"] * 24}]
        r["reboot_drivers"] = []
        NINJA_PATCHES.append(r)
    if random.random() < 0.38:                         # missing this month's cumulative
        NINJA_PATCHES.append(ninja_rec(dv, cum_this, "critical", "missed", random.randint(0, 9)))
    if random.random() < 0.14:                         # chronically failing, raise-worthy
        NINJA_PATCHES.append(ninja_rec(dv, cum_last, "critical", "failed",
                                       random.randint(10, 34), error=random.choice(WU_ERRORS)))
    for name, sev in THIRD:                            # third-party stragglers
        if random.random() < 0.16:
            NINJA_PATCHES.append(ninja_rec(dv, name, sev, "missed", random.randint(0, 21), "Third Party Updates"))

# ------------------------------------------------------------ ManageEngine --
ME_DEVICES, ME_RECORDS, ME_FLEET = [], [], {}
BRANCHES = ["DC-North", "DC-South"]
ME_PATCHES = [
    # (patch file, bulletin, sev, type, vendor, released_days, reboot)
    (f"windows10.0-kb5044281-x64.msu", "MS26-JUL12", "critical", "Security Updates", "Microsoft", 6, True),
    (f"windows10.0-kb5041580-x64.msu", "MS26-JUN16", "critical", "Security Updates", "Microsoft", 34, True),
    ("SQLServer2019-KB5040948-x64.exe", "MS26-MAY9", "high", "Security Updates", "Microsoft", 62, True),
    ("googlechromestandaloneenterprise64.msi", "TU-017", "critical", "Third Party Updates", "Google", 5, False),
    ("7z2408-x64.exe", "TU-024", "high", "Third Party Updates", "Igor Pavlov", 12, False),
    ("npp.8.7.1.Installer.x64.exe", "TU-034", "medium", "Third Party Updates", "Notepad++", 19, False),
    ("VC_redist.x64_14.40.exe", "MSWU-3550", "low", "Non Security Updates", "Microsoft", 27, False),
    ("openssl-3.0.14.rpm", "TU-201", "high", "Third Party Updates", "OpenSSL", 41, False),
    ("putty-0.81-installer.msi", "TU-118", "medium", "Third Party Updates", "Simon Tatham", 15, False),
    ("java-8u421-linux-x64.rpm", "TU-160", "high", "Third Party Updates", "Oracle", 77, False),
]
SEV_ORD = {"critical": 0, "high": 1, "medium": 2, "low": 3}

for i in range(1, 61):
    is_lnx = i % 4 == 0
    name = (f"LNX-{'WEB' if i % 2 else 'APP'}-{i:02d}" if is_lnx else
            f"SRV-{random.choice(['SQL','APP','FILE','DC','WEB'])}-{i:02d}")
    rid = str(38000000 + i)
    offline = random.random() < 0.08
    last_seen = 0 if not offline else random.randint(5, 60)
    branch = random.choice(BRANCHES)
    dev = {"resource_id": rid, "name": name, "os": random.choice(LNX if is_lnx else WIN_SRV),
           "dept": branch, "owner": "svc.patching", "ip": ip("10.20.30"),
           "match_names": [name.lower()], "macs": [mac()],
           "last_contact": int((NOW - last_seen * 86400) * 1000),
           "last_boot": int((NOW - random.randint(24, 2000) * 3600) * 1000),
           "last_seen": last_seen, "offline": offline, "branch": branch,
           "os_platform": "Linux" if is_lnx else "Windows", "source": "manageengine"}
    missing, counts = [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    for p, bull, sev, ptype, vendor, rel, _rb in ME_PATCHES:
        plat_ok = (is_lnx and (p.endswith(".rpm"))) or (not is_lnx and not p.endswith(".rpm"))
        if not plat_ok or random.random() > 0.32:
            continue
        failing = random.random() < 0.06
        missing.append({"patch": p, "bulletin": bull, "sev": sev, "approved": True,
                        "type": ptype, "vendor": vendor, "released_days": rel, "failing": failing})
        counts[sev] += 1; counts["total"] += 1
        days_out = min(rel, random.randint(0, rel))
        rec = {"asset": name, "os": dev["os"], "dept": dev["dept"], "patch": p, "cve": "",
               "sev": sev, "status": "failed" if failing else "missed", "type": ptype,
               "age": rel, "last_seen": last_seen, "offline": offline, "error": "",
               "source": "manageengine", "bulletin": bull,
               "first_seen": (TODAY - datetime.timedelta(days=days_out)).isoformat(),
               "days_outstanding": days_out}
        ME_RECORDS.append(rec)
    missing.sort(key=lambda m: (SEV_ORD[m["sev"]], -(m["released_days"] or 0)))
    dev["missing_count"], dev["critical_count"], dev["high_count"] = counts["total"], counts["critical"], counts["high"]
    ME_DEVICES.append(dev)
    ME_FLEET[rid] = {"missing": missing, "counts": counts, "approved_all": True}

# per-patch rollup from the fleet
ME_ROLLUP = []
for idx, (p, bull, sev, ptype, vendor, rel, rb) in enumerate(ME_PATCHES):
    miss = sum(1 for st in ME_FLEET.values() for m in st["missing"] if m["patch"] == p and not m["failing"])
    fail = sum(1 for st in ME_FLEET.values() for m in st["missing"] if m["patch"] == p and m["failing"])
    if miss + fail == 0:
        continue
    ME_ROLLUP.append({"patch_id": 400000 + idx, "bulletin": bull, "patch": p, "desc": f"{vendor} — {p}",
                      "sev": sev, "type": ptype, "vendor": vendor, "missing": miss, "failed": fail,
                      "installed": 60 - miss - fail, "needs_reboot": rb, "released_days": rel,
                      "superseded": False, "platform": "Linux" if p.endswith(".rpm") else "Windows",
                      "source": "manageengine"})
ME_ROLLUP.sort(key=lambda r: -(r["missing"] + r["failed"]))

ME_CYCLES = [
    {"name": "WK 1 - Pilot ring - Sunday - Win", "platform": "Windows", "targets": 6, "day": "Sunday", "category": "Weekly rings (OS)"},
    {"name": "WK 2 - Internal - Friday - Win", "platform": "Windows", "targets": 18, "day": "Friday", "category": "Weekly rings (OS)"},
    {"name": "WK 3 - Test estate - Friday - Win", "platform": "Windows", "targets": 12, "day": "Friday", "category": "Weekly rings (OS)"},
    {"name": "WK 4 - Production - Friday - Win", "platform": "Windows", "targets": 16, "day": "Friday", "category": "Weekly rings (OS)"},
    {"name": "WK 2 - Internal - Friday - Linux", "platform": "Linux", "targets": 8, "day": "Friday", "category": "Weekly rings (OS)"},
    {"name": "WK 4 - Production - Friday - Linux", "platform": "Linux", "targets": 7, "day": "Friday", "category": "Weekly rings (OS)"},
    {"name": "3rd Party - Browsers - Saturday", "platform": "Windows", "targets": 45, "day": "Saturday", "category": "Third-party apps"},
    {"name": "3rd Party - Zip tools - Wednesday", "platform": "Windows", "targets": 45, "day": "Wednesday", "category": "Third-party apps"},
    {"name": "3rd Party - NotePad++ - Monday", "platform": "Windows", "targets": 45, "day": "Monday", "category": "Third-party apps"},
    {"name": "3rd Party - Java - Tuesday", "platform": "Windows", "targets": 30, "day": "Tuesday", "category": "Third-party apps"},
    {"name": "WK 3 - SQL cluster - Thursday", "platform": "Windows", "targets": 5, "day": "Thursday", "category": "SQL"},
    {"name": "DC Maintenance - Win", "platform": "Windows", "targets": 4, "day": "", "category": "Maintenance"},
]
for c in ME_CYCLES:
    c.update({"modified_days": random.randint(3, 90), "owner": "Patch Admin",
              "task_id": str(910000 + random.randint(1, 999)), "template_id": str(880000 + random.randint(1, 999)),
              "source": "manageengine"})

ME_APPROVAL = {"missing_total": sum(st["counts"]["total"] for st in ME_FLEET.values()),
               "critical_total": sum(st["counts"]["critical"] for st in ME_FLEET.values()),
               "not_approved": 0, "all_approved": True}

# ---------------------------------------------------------------- Rapid7 ----
R7 = []
def r7_asset(host, os_name, region, has_agent=True, crit=0, sev=0, total=0, risk=0,
             exploits=0, owner="", crit_label="Medium"):
    aid = f"r7-{len(R7):04d}"
    R7.append({"id": aid, "rapid7_id": aid, "host_name": host, "ip": ip("10.20.40" if "SRV" in host or "LNX" in host else "10.20.10"),
               "mac": mac(), "os": os_name, "owner": owner or random.choice(OWNERS),
               "criticality": crit_label, "location": [random.choice(["London", "Manchester", "Austin", "Chicago"])],
               "region": region, "instance": "eu" if region == "EMEA" else "us",
               "has_agent": has_agent, "exploits": exploits, "critical_vulns": crit,
               "severe_vulns": sev, "moderate_vulns": max(0, total - crit - sev), "total_vulns": total,
               "risk_score": risk, "last_assessed": iso_days_ago(random.choice([0, 0, 1, 2, 3, 5, 9, 25])),
               "id_sources": ["insight-agent" if has_agent else "network-scan"]})

for dv in NINJA_DEVICES:                                # endpoints, mostly healthy
    region = "Americas" if "US" in dv["org"] else "EMEA"
    crit = random.choice([0, 0, 0, 1, 2]); sev = random.randint(0, 6)
    r7_asset(dv["name"], dv["os"], region, has_agent=random.random() > 0.08,
             crit=crit, sev=sev, total=crit + sev + random.randint(0, 10),
             risk=crit * 900 + sev * 250 + random.randint(0, 800), exploits=1 if crit >= 2 else 0)
for dv in ME_DEVICES:                                   # servers, riskier tail
    crit = random.choice([0, 0, 1, 2, 4, 7]); sev = random.randint(1, 14)
    r7_asset(dv["name"], dv["os"], "EMEA", has_agent=random.random() > 0.15,
             crit=crit, sev=sev, total=crit + sev + random.randint(2, 20),
             risk=crit * 1100 + sev * 300 + random.randint(0, 1500),
             exploits=1 if crit >= 4 else 0, owner="svc.patching",
             crit_label="Very High" if crit >= 4 else "High")
# deliberate coverage gaps: endpoints not in Ninja, servers in neither tool
for host, os_name in [("WS-MKT-99", "Windows 11 23H2"), ("LT-EXEC-77", "Windows 11 24H2")]:
    r7_asset(host, os_name, "EMEA", has_agent=False, crit=2, sev=5, total=11, risk=3400, exploits=1, crit_label="High")
for host, os_name in [("EC2-LEGACY-01", "Windows Server 2016 Datacenter"),
                      ("LNX-OLD-02", "CentOS Linux 7"), ("BUILD-AGENT-05", "Ubuntu Linux 20.04")]:
    r7_asset(host, os_name, "Americas", has_agent=False, crit=random.randint(3, 8), sev=12,
             total=28, risk=random.randint(6000, 12000), exploits=1, crit_label="Very High")

# ----------------------------------------- Aged vulns & Patch Tuesday (EU console) --
# Both features read a cached "sweep" of the on-prem console; seed one so the two
# newer tabs have something to show without needing real console credentials.
_SWEEP_HOSTS = [d["name"] for d in NINJA_DEVICES] + [d["name"] for d in ME_DEVICES]
PT_DATES = _pt_cycles(6)   # last 6 Patch Tuesdays, newest first


def _sweep_devices(n, age_lo, age_hi):
    hosts = random.sample(_SWEEP_HOSTS, min(n, len(_SWEEP_HOSTS)))
    return sorted(({"host": h, "age_days": (age := random.randint(age_lo, age_hi)),
                    "since": iso_days_ago(age)} for h in hosts), key=lambda d: -d["age_days"])


# Long-open findings for the cleanup worklist — a spread of products/severities/ages
# so every "older than" bucket on the tab has something in it.
_AGED_CATALOG = [
    ("ssl-rc4-cipher", ["CVE-2013-2566"], "TLS/SSL", "RC4 Cipher Suites Supported", "Moderate", 4.0, 22, 730, 1100),
    ("openssl-sweet32", ["CVE-2016-2183"], "OpenSSL", "OpenSSL: Sweet32 Birthday Attack (64-bit block ciphers)", "Moderate", 5.9, 15, 420, 900),
    ("smb-eternalblue", ["CVE-2017-0144"], "Microsoft Windows", "MS17-010: Windows SMBv1 Remote Code Execution (EternalBlue)", "Critical", 8.1, 6, 400, 780),
    ("openssh-user-enum", ["CVE-2018-15473"], "OpenSSH", "OpenSSH User Enumeration Vulnerability", "Low", 5.3, 9, 200, 600),
    ("apache-httpd-privesc", ["CVE-2019-0211"], "Apache", "Apache HTTP Server Local Privilege Escalation", "Severe", 7.8, 3, 500, 950),
    ("java-deserialization", ["CVE-2020-2883"], "Oracle Java", "Oracle Java SE Unspecified Vulnerability (Deserialization)", "Critical", 9.8, 11, 300, 850),
    ("acrobat-heap-overflow", ["CVE-2021-28550"], "Adobe Acrobat", "Adobe Acrobat Reader DC Heap-Based Buffer Overflow", "Severe", 7.8, 27, 190, 500),
    ("7zip-oob-write", ["CVE-2022-29072"], "7-Zip", "7-Zip Out-of-Bounds Write / Command Execution", "Severe", 7.0, 14, 250, 620),
    ("chrome-old-uxss", ["CVE-2016-5198"], "Google Chrome", "Google Chrome Universal Cross-Site Scripting", "Severe", 6.1, 8, 640, 1000),
    ("tls-poodle", ["CVE-2014-3566"], "TLS/SSL", "SSLv3 POODLE Padding Oracle Vulnerability", "Moderate", 4.3, 33, 900, 1400),
    ("smb-signing-disabled", [], "Microsoft Windows", "SMB Signing Not Required", "Moderate", 5.3, 41, 95, 220),
    ("print-nightmare", ["CVE-2021-34527"], "Microsoft Windows", "Windows Print Spooler Remote Code Execution (PrintNightmare)", "Critical", 8.8, 5, 280, 700),
]
AGED_VULNS = []
for vid, cve, product, title, sev, cvss, n_dev, age_lo, age_hi in _AGED_CATALOG:
    devices = _sweep_devices(n_dev, age_lo, age_hi)
    AGED_VULNS.append({"vid": vid, "cve": cve, "product": product, "title": title,
                       "severity": sev, "cvss": cvss, "oldest_age_days": devices[0]["age_days"],
                       "device_count": len(devices), "devices": devices})
AGED_RESULT = {"vulns": AGED_VULNS, "scanned_assets": len(_SWEEP_HOSTS), "aged_vuln_count": len(AGED_VULNS),
               "elapsed_s": 68.4, "instance": "eu",
               "note": "Aged findings (≥90d) from the EU on-prem console."}

# Patch Tuesday tracking — this cycle's release wave, plus a couple of "other new"
# arrivals (one genuinely new CVE, one older CVE only just detected on a device).
PT_LATEST, PT_OLDCYCLE = PT_DATES[0].isoformat(), PT_DATES[3].isoformat()
_PT_WAVE = [
    ("msft-kb5044284-01", ["CVE-2024-38077"], "Microsoft Windows", "Windows Remote Desktop Licensing Service Remote Code Execution", "Critical", 9.8, 52),
    ("msft-kb5044284-02", ["CVE-2024-38063"], "Microsoft Windows", "Windows TCP/IP Remote Code Execution", "Critical", 9.8, 60),
    ("msft-kb5044284-03", ["CVE-2024-43491"], "Microsoft Windows", "Windows Update Servicing Stack Vulnerability", "Severe", 7.8, 34),
    ("msft-kb5044284-04", ["CVE-2024-38119"], "Microsoft Windows", "Windows Network Address Translation Remote Code Execution", "Severe", 7.1, 18),
]
PT_VULNS = []
for vid, cve, product, title, sev, cvss, n_dev in _PT_WAVE:
    devices = _sweep_devices(n_dev, 1, 4)
    for d in devices:
        d["since"] = PT_LATEST + "T09:14:00+00:00"
        d["age_days"] = 2
    PT_VULNS.append({"vid": vid, "cve": cve, "product": product, "title": title, "severity": sev, "cvss": cvss,
                     "published": PT_LATEST, "first_seen": PT_LATEST, "device_count": len(devices), "devices": devices})
_new_first_seen = (PT_DATES[0] + datetime.timedelta(days=3)).isoformat()
_older_first_seen = (PT_DATES[0] + datetime.timedelta(days=2)).isoformat()
for vid, cve, product, title, sev, cvss, n_dev, published, first_seen in [
    ("chrome-new-uxss", ["CVE-2024-6778"], "Google Chrome", "Google Chrome Inappropriate Implementation in V8",
     "Severe", 8.1, 9, _new_first_seen, _new_first_seen),
    ("java-old-detected", ["CVE-2019-2745"], "Oracle Java", "Oracle Java SE Unspecified Vulnerability",
     "Moderate", 5.3, 6, (PT_DATES[3] + datetime.timedelta(days=5)).isoformat(), _older_first_seen),
]:
    devices = _sweep_devices(n_dev, 1, 3)
    for d in devices:
        d["since"] = first_seen + "T09:14:00+00:00"
        d["age_days"] = 2
    PT_VULNS.append({"vid": vid, "cve": cve, "product": product, "title": title, "severity": sev, "cvss": cvss,
                     "published": published, "first_seen": first_seen, "device_count": len(devices), "devices": devices})
PT_RESULT = {"vulns": PT_VULNS, "scanned_assets": len(_SWEEP_HOSTS), "recent_vuln_count": len(PT_VULNS),
             "window_start": PT_DATES[-1].isoformat(), "pt_dates": [d.isoformat() for d in PT_DATES],
             "elapsed_s": 71.2, "instance": "eu",
             "note": f"Recent findings since {PT_DATES[-1].isoformat()} (last 6 Patch Tuesday cycles) "
                     "from the EU on-prem console."}

# ------------------------------------------------------------ Freshservice --
FS = [{"hostname": d["name"], "asset_state": "In Use", "end_of_life": None} for d in NINJA_DEVICES]
FS.append({"hostname": "WS-MKT-99", "asset_state": "Retired", "end_of_life": iso_days_ago(120)[:10]})
FS.append({"hostname": "LT-OLD-12", "asset_state": "Retired", "end_of_life": iso_days_ago(200)[:10]})

# ---------------------------------------------------------------- history ---
HIST = []
nj_fail, nj_missed, nj_reboot, nj_raise = 34, 130, 14, 22
r7_crit, r7_expl = 260, 38
me_missed, me_crit = 420, 60
for d in range(29, -1, -1):
    day = (TODAY - datetime.timedelta(days=d)).isoformat()
    drift = lambda v, lo=-4, hi=3: max(0, v + random.randint(lo, hi))
    nj_fail, nj_missed = drift(nj_fail), drift(nj_missed, -8, 6)
    nj_reboot, nj_raise = drift(nj_reboot, -3, 3), drift(nj_raise, -2, 2)
    r7_crit, r7_expl = drift(r7_crit, -10, 6), drift(r7_expl, -2, 2)
    me_missed, me_crit = drift(me_missed, -12, 9), drift(me_crit, -3, 3)
    HIST.append({"date": day,
                 "ninja": {"missed": nj_missed, "failed": nj_fail, "reboot": nj_reboot,
                           "to_raise": nj_raise, "critical": nj_missed // 4},
                 "rapid7": {"assets": len(R7), "with_agent": int(len(R7) * 0.86),
                            "agentless": int(len(R7) * 0.14), "exploited": r7_expl,
                            "critical_findings": r7_crit, "severe_findings": r7_crit * 3,
                            "risk": 1_400_000 + r7_crit * 900,
                            "by_region": {"eu": {"assets": int(len(R7) * .62), "critical_findings": int(r7_crit * .6), "exploited": int(r7_expl * .6), "risk": 860_000},
                                          "us": {"assets": int(len(R7) * .38), "critical_findings": int(r7_crit * .4), "exploited": int(r7_expl * .4), "risk": 540_000}}},
                 "manageengine": {"missed": me_missed, "failed": me_missed // 18,
                                  "critical": me_crit, "patches": len(ME_ROLLUP)}})

ANNOTATIONS = {
    "kb:KB5041585": {"status": "raised", "ticket": "CHG-1042", "note": "Raised to IT Ops — failing on finance ring", "tags": "it-ops", "updated": (TODAY - datetime.timedelta(days=3)).isoformat()},
    "asset:EC2-LEGACY-01": {"status": "pending_decom", "ticket": "REQ-2210", "note": "Decom scheduled end of month", "tags": "cleanup", "updated": (TODAY - datetime.timedelta(days=6)).isoformat()},
}

# ------------------------------------------------------------------ write ---
def first_seen_map(records, source):
    return {trends._key(p): p["first_seen"] for p in records if p.get("source") == source}

if __name__ == "__main__":
    cache.save("ninja_patches", NINJA_PATCHES)
    cache.save("ninja_devices", NINJA_DEVICES)
    cache.save("first_seen_ninjaone", first_seen_map(NINJA_PATCHES, "ninjaone"))
    cache.save("manageengine_patches", ME_RECORDS)
    cache.save("manageengine_devices", ME_DEVICES)
    cache.save("manageengine_updates", ME_ROLLUP)
    cache.save("manageengine_cycles", ME_CYCLES)
    cache.save("manageengine_fleet", ME_FLEET)
    cache.save("manageengine_approval", ME_APPROVAL)
    cache.save("first_seen_manageengine", first_seen_map(ME_RECORDS, "manageengine"))
    cache.save("rapid7_assets", [a for a in R7 if a["instance"] == "eu"])
    cache.save("rapid7_assets_us", [a for a in R7 if a["instance"] == "us"])
    cache.save("rapid7_aged_eu", AGED_RESULT)
    cache.save("rapid7_pt_eu", PT_RESULT)
    cache.save("freshservice_assets", FS)
    cache.save("history", HIST)
    cache.save("annotations", ANNOTATIONS)
    print(f"Seeded demo estate: {len(NINJA_DEVICES)} endpoints ({len(NINJA_PATCHES)} patch records), "
          f"{len(ME_DEVICES)} servers ({len(ME_RECORDS)} records, {len(ME_ROLLUP)} rollup, {len(ME_CYCLES)} cycles), "
          f"{len(R7)} Rapid7 assets, {len(AGED_VULNS)} aged vulns, {len(PT_VULNS)} Patch Tuesday vulns, "
          f"{len(FS)} Freshservice assets, {len(HIST)} days of history.")
    print("Run:  python app.py   ->  http://127.0.0.1:8000")
