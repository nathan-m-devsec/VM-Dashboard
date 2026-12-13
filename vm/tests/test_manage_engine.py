"""ManageEngine Patch Manager Plus reader and routes.

The first ManageEngine integration was removed because a failed page read as
"no more pages" and half an estate was stored as current. These tests hold the
replacement to its promise: a complete pull or nothing, and its age on show.
Recorded shapes are the real API's, with made-up names."""
import pytest

import cache
import manage_engine as me
import server

MS = 1794826332570          # 2026-11-16 in ManageEngine's milliseconds


def _system(rid, name, os_name="Windows Server 2022 Standard Edition (x64)", platform="Windows", live=1,
            scan=MS, reboot="false"):
    return {"resource_id": rid, "resource_name": name, "fqdn_name": f"{name}.corp.test",
            "domain_netbios_name": "CORP", "branch_office_name": "ACME-DC-PROXY", "ip_address": "10.0.0.1",
            "os_name": os_name, "os_platform_name": platform, "computer_live_status": live,
            "resource_health_status": 3, "scan_status": 228, "last_scan_time": scan,
            "last_successful_scan": scan, "last_patched_time": MS - 86400000 * 3,
            "agent_last_contact_time": MS, "resourcetorebootdetails.reboot_req_status": reboot,
            "agent_version": "11.4", "critical_patch_count": 1, "important_patch_count": 2,
            "moderate_patch_count": 0, "low_patch_count": 0}


def _patch(pid, name, sev="Critical", kind="Security Updates", code=None, remark="--"):
    return {"patch_id": pid, "patchname": name, "patch_description": f"Update ({name})",
            "bulletinid": "MS26-NOV3", "vendor_name": "Microsoft", "severity": sev, "update_type": kind,
            "patch_released_time": str(MS - 86400000 * 6), "install_error_code": code if code is not None else "--",
            "deployment_remarks": remark, "patch_status": "Missing", "patch_approval_status": "approved"}


class _Resp:
    def __init__(self, body, status=200):
        self._body, self.status_code, self.headers = body, status, {}

    def json(self):
        return self._body


class FakeSession:
    """Answers the endpoints fetch() calls, in pages of `page` rows."""
    def __init__(self, systems, computers, report, deployments=(), short_by=0, page=100):
        self.systems, self.computers, self.report = systems, computers, report
        self.deployments, self.short_by, self.page = list(deployments), short_by, page
        self.trust_env, self.calls = False, []

    def get(self, url, params=None, timeout=None, headers=None):
        path = url.replace(me.BASE, "")
        params = params or {}
        self.calls.append((path, dict(params)))
        if path == "/api/1.4/patch/summary":
            return _Resp({"message_response": {"summary": {"patch_summary": {"missing_patches": 3},
                                                           "apd_summary": {"number_of_apd_tasks": 2}}}})
        lists = {"/api/1.4/patch/allsystems": ("allsystems", self.systems),
                 "/api/1.4/som/computers": ("computers", self.computers),
                 "/api/1.4/patch/viewconfig": ("viewconfig", self.deployments)}
        if path in lists:
            key, rows = lists[path]
            page, size = params["page"], params["pagelimit"]
            chunk = rows[(page - 1) * size: page * size]
            total = len(rows) + (self.short_by if key == "allsystems" else 0)
            return _Resp({"message_response": {key: chunk, "total": total, "page": page, "limit": size}})
        if path == "/dcapi/threats/systemreport/patches":
            page, size = params["page"], params["pageLimit"]
            pages = max(1, -(-len(self.report) // size))
            return _Resp({"metadata": {"totalRecords": str(len(self.report)), "totalPages": pages, "page": page},
                          "message_response": {"systemreport": self.report[(page - 1) * size: page * size]}})
        if path == "/dcapi/threats/patches":
            if params.get("cveids") == "CVE-2026-0001":
                return _Resp({"metadata": {"totalRecords": "1", "totalPages": 1, "page": 1},
                              "message_response": {"patches": [{"patchid": "11", "patchname": "windows-kb5131080.msu",
                                                                "patch_description": "Nov CU (KB5131080)",
                                                                "bulletinid": "MS26-NOV3", "vendor_name": "Microsoft",
                                                                "missing_system_count": 2}]}})
            return _Resp({"response_code": 204, "status": "error", "error_description": "no content"})
        return _Resp({"errorCode": "404"}, 404)


@pytest.fixture
def estate(monkeypatch):
    systems = [_system(1, "SRV-A"), _system(2, "SRV-B", reboot="true"),
               _system(3, "LNX-C", os_name="Red Hat Enterprise Linux 9", platform="Linux")]
    computers = [{"resource_id": r, "installation_status": 22} for r in (1, 2, 3)] + [
        {"resource_id": 9, "resource_name": "SRV-NEW", "fqdn_name": "SRV-NEW.corp.test", "os_name": "Windows Server 2019",
         "os_platform_name": "Windows", "installation_status": 29, "computer_live_status": 2}]
    report = [
        {"resource_id": "1", "patches": [_patch("11", "windows-kb5131080.msu"),
                                          _patch("12", "chrome.msi", sev="Important", kind="Third Party Updates",
                                                 code="1603", remark="Fatal error during installation")]},
        {"resource_id": "2", "patches": [_patch("11", "windows-kb5131080.msu"),
                                          _patch("13", "kb-already.msu", remark="dc.db.agent.patchinstall.already_inst")]},
        {"resource_id": "3", "patches": [_patch("14", "glibc-fix", sev="Unrated", kind="Non Security Updates")]},
    ]
    sess = FakeSession(systems, computers, report, deployments=[
        {"collection_id": 7, "collection_name": "Wk4 servers", "config_label": "dc.conf.conf_param.Install_Patches",
         "status_label": "dc.db.config.status.retry_in_progress", "total_target_count": 8, "success_count": 6,
         "failed_count": 1, "yet_to_apply_count": 1, "retry_inprogress_count": 0,
         "collection_modified_time": MS, "modifieduser.first_name": "Ops"}])
    monkeypatch.setattr(me, "_session", lambda: sess)
    monkeypatch.setattr(me, "_token", lambda s, force=False: "token")
    monkeypatch.setattr(me, "available", lambda: True)
    monkeypatch.setattr(me.time, "sleep", lambda s: None)
    return sess


def test_a_pull_reads_machines_patches_and_tasks(estate):
    d = me.fetch()
    by = {s["name"]: s for s in d["systems"]}
    assert set(by) == {"SRV-A", "SRV-B", "LNX-C", "SRV-NEW"}
    assert by["SRV-A"]["kind"] == "server" and by["LNX-C"]["kind"] == "linux"
    assert by["SRV-B"]["reboot_pending"] is True
    # On the agent roster, never scanned: kept, so Coverage can say so.
    assert by["SRV-NEW"]["agent"] == "install failed" and by["SRV-NEW"]["scan"] == "not scanned"
    assert by["SRV-A"]["last_good_scan"].startswith("2026-11-16")
    rows = {p["id"]: p for p in d["patches"]["1"]}
    assert rows["11"]["kb"] == "KB5131080" and rows["11"]["severity"] == "critical"
    assert d["deployments"][0]["status"] == "retry in progress" and d["deployments"][0]["failed"] == 1


def test_a_failed_install_is_a_missing_patch_with_an_error(estate):
    d = me.fetch()
    chrome = next(p for p in d["patches"]["1"] if p["id"] == "12")
    assert chrome["status"] == "failed" and "Fatal error" in chrome["error"] and "1603" in chrome["error"]
    already = next(p for p in d["patches"]["2"] if p["id"] == "13")
    assert already["status"] == "missing" and already["error"] is None


def test_only_security_and_third_party_updates_count(estate):
    d = me.fetch()
    assert [p["counted"] for p in d["patches"]["3"]] == [False]
    assert all(p["counted"] for p in d["patches"]["1"])


def test_a_short_read_is_refused_not_stored_as_the_estate(estate):
    """The API says 4 machines; only 3 arrive. The old reader stored that."""
    estate.short_by = 1
    with pytest.raises(me.ManageEngineError, match="read 3 of 4"):
        me.fetch()


def test_a_server_error_mid_pull_raises_rather_than_ending_the_list(estate, monkeypatch):
    real = estate.get

    def flaky(url, **kw):
        if "systemreport" in url:
            return _Resp({}, 503)
        return real(url, **kw)

    estate.get = flaky
    with pytest.raises(me.ManageEngineError):
        me.fetch()


def test_pages_are_followed_to_the_end(estate):
    estate.systems = [_system(i, f"SRV-{i}") for i in range(1, 251)]
    estate.computers = [{"resource_id": i, "installation_status": 22} for i in range(1, 251)]
    d = me.fetch()
    assert len(d["systems"]) == 250
    assert [p["page"] for path, p in estate.calls if path.endswith("allsystems")] == [1, 2, 3]


def test_the_refresh_stores_both_files_and_refuses_to_shrink(estate, fake_secrets):
    out = server._refresh_manageengine()
    assert out["devices"] == 4 and out["count"] == 4          # 5 rows; the glibc bugfix is not counted
    _, data = cache.load("manageengine")
    _, patches = cache.load("manageengine_patches")
    assert len(data["systems"]) == 4 and "patches" not in data and set(patches) == {"1", "2", "3"}
    # Next pull reads 1 machine: refused, previous kept.
    estate.systems, estate.computers, estate.report = estate.systems[:1], estate.computers[:1], estate.report[:1]
    with pytest.raises(RuntimeError, match="kept the previous pull"):
        server._refresh_manageengine()
    assert len(cache.load("manageengine")[1]["systems"]) == 4


def test_the_routes_serve_machines_rows_and_one_host(estate, fake_secrets, client):
    server._refresh_manageengine()
    body = client.get("/api/manageengine").get_json()
    a = next(s for s in body["systems"] if s["name"] == "SRV-A")
    assert a["counts"] == {"missing": 1, "failed": 1, "critical": 1, "important": 1, "other": 0}
    assert body["deployments"][0]["name"] == "Wk4 servers" and body["stale"] is False

    rows = client.get("/api/server-patches").get_json()["patches"]
    assert {r["source"] for r in rows} == {"manageengine"}
    assert not any(r["patch"] == "glibc-fix" for r in rows)
    assert any(r["status"] == "failed" and r["asset"] == "SRV-A.corp.test" for r in rows)
    assert [r["asset"] for r in rows if r["status"] == "reboot"] == ["SRV-B.corp.test"]
    assert all(r["days_outstanding"] >= 0 for r in rows)

    one = client.get("/api/manageengine/host?name=srv-a.other.domain").get_json()
    assert one["found"] and one["system"]["name"] == "SRV-A"
    assert one["patches"][0]["status"] == "failed"              # failures first
    lnx = client.get("/api/manageengine/host?name=LNX-C").get_json()
    assert lnx["uncounted"] == 1 and lnx["counts"]["missing"] == 0
    assert client.get("/api/manageengine/host?name=nope").get_json()["found"] is False


def test_routes_are_empty_not_failing_before_the_first_pull(client):
    assert client.get("/api/manageengine").get_json()["systems"] == []
    assert client.get("/api/server-patches").get_json()["patches"] == []
    assert client.get("/api/manageengine/host?name=x").get_json()["found"] is False


def test_it_is_on_the_source_status_clock(estate, fake_secrets, client):
    server._refresh_manageengine()
    src = {s["source"]: s for s in client.get("/api/source-status").get_json()["sources"]}
    assert src["manageengine"]["has_data"] and not src["manageengine"]["manual_sweep"]


def test_a_cve_is_answered_with_the_servers_lacking_its_patch(estate):
    d = me.fetch()
    lookups = {}
    answers, looked, problem = me.resolve_cves(["CVE-2026-0001", "CVE-2026-9999"], d, lookups)
    assert looked == 2 and problem is None
    a = answers["CVE-2026-0001"]
    assert a["known"] and a["servers"] == 2 and a["kbs"] == ["KB5131080"]
    assert sorted(a["hosts"]) == ["SRV-A.corp.test", "SRV-B.corp.test"]
    assert answers["CVE-2026-9999"]["known"] is False
    # Asked again within the day: read, not looked up.
    _, looked, _ = me.resolve_cves(["CVE-2026-0001"], d, lookups)
    assert looked == 0


def test_hosts_missing_matches_by_kb_too(estate):
    d = me.fetch()
    assert [s["name"] for s, _ in me.hosts_missing(d, kbs=["kb5131080"])] == ["SRV-A", "SRV-B"]
    assert me.hosts_missing(d) == []


def test_no_credentials_is_a_plain_message(monkeypatch):
    monkeypatch.setattr(me, "available", lambda: False)
    with pytest.raises(RuntimeError, match="set_manageengine_key"):
        server._refresh_manageengine()


# ------------------------------------------------------------- overdue view


def _apd(name, targets, status="3", template=501):
    return {"task_name": name, "total_target": targets, "task_id": name, "os_platform_name": "Windows",
            "collection_status": status, "template_id": str(template), "task_modified_time": str(MS),
            "task_creation_time": str(MS), "first_name": "Ops"}


@pytest.fixture
def with_rings(estate):
    real = estate.get

    def get(url, params=None, timeout=None, headers=None):
        path = url.replace(me.BASE, "")
        if path == "/api/1.4/patch/apdTaskListdetails":
            estate.calls.append((path, dict(params or {})))
            return _Resp({"message_response": {"total": 3, "limit": 25, "page": 1, "apdtasklistdetails": [
                _apd("Ring 2 - Pilot - Thursday - Win", "272"), _apd("Spare ring - Thursday", "726", status="5"),
            ]}})
        if path == "/api/1.4/patch/deploymentpolicies":
            return _Resp({"message_response": {"total": 1, "deploymentpolicies": [
                {"template_id": 501, "template_name": "Ring 2 - Pilot - Thursday - W"}]}})
        return real(url, params=params, timeout=timeout, headers=headers)

    estate.get = get
    return estate


def test_the_removal_tool_and_agent_updates_are_not_counted():
    row = {"type": "Security Updates", "name": "windows-kb890830-x64-v5.147.exe"}
    assert not me.is_counted(row)
    assert not me.is_counted({"type": "Third Party Updates", "name": "datadog-agent-7-latest.amd64_7.85.4.msi"})
    assert me.is_counted({"type": "Third Party Updates", "name": "googlechromestandaloneenterprise64.msi"})
    assert not me.is_counted({"type": "Non Security Updates", "name": "glibc-fix"})


def test_the_patch_rings_come_with_the_pull_and_say_when_the_list_is_short(with_rings):
    rings = me.fetch()["rings"]
    assert rings["total"] == 3 and rings["read"] == 2
    first = rings["tasks"][0]
    assert first["name"].startswith("Ring 2") and first["targets"] == 272 and first["policy"].startswith("Ring 2")
    assert rings["tasks"][-1]["suspended"] is True
    # Any paging parameter is redirected by ManageEngine: none is sent.
    assert [p for path, p in with_rings.calls if path.endswith("apdTaskListdetails")] == [{}]


def test_unreadable_rings_never_cost_the_pull(estate):
    d = me.fetch()                       # the fake answers the ring list with a 404
    assert len(d["systems"]) == 4 and d["rings"]["tasks"] == [] and "HTTP 404" in d["rings"]["problem"]


def test_rows_carry_the_rapid7_owner_and_the_build_group(estate, fake_secrets, client, seed_cache, monkeypatch):
    monkeypatch.setattr(server, "BUILD_MIN", 2)
    monkeypatch.setattr(server, "BUILD_PATCHES", 1)
    # SRV-A and SRV-B lack the same counted patch set only if their rows match.
    estate.report[1]["patches"] = [_patch("11", "windows-kb5131080.msu"), _patch("12", "chrome.msi", kind="Third Party Updates")]
    estate.report[0]["patches"] = [_patch("11", "windows-kb5131080.msu"), _patch("12", "chrome.msi", kind="Third Party Updates")]
    seed_cache("rapid7_assets", [{"host_name": "srv-a.corp.test", "owner": "Billing"}])
    server._refresh_manageengine()
    rows = client.get("/api/server-patches").get_json()["patches"]
    a = next(r for r in rows if r["asset"].startswith("SRV-A"))
    b = next(r for r in rows if r["asset"].startswith("SRV-B"))
    assert a["owner"] == "Billing" and b["owner"] is None
    assert a["build"] == b["build"] == 1 and a["build_size"] == 2


def test_posture_gets_the_server_backlog_in_four_numbers(estate, fake_secrets, client):
    """Posture's Patching light counts servers too: counted
    missing patches, those out 30 days or more, failed, and servers behind."""
    import datetime as dt

    server._refresh_manageengine()
    _, data = cache.load("manageengine")
    ids = [s["resource_id"] for s in data["systems"]]
    now = dt.datetime.now(dt.timezone.utc)
    old = (now - dt.timedelta(days=45)).isoformat()
    new = (now - dt.timedelta(days=3)).isoformat()
    row = lambda i, rel, status="missing", name="windows-kb5131080.msu": {   # noqa: E731
        "id": i, "name": name, "kb": "KB1", "type": "Security Updates", "counted": True,
        "severity": "important", "status": status, "released": rel, "error": None}
    cache.save("manageengine_patches", {
        ids[0]: [row("1", old), row("2", new, "failed")],
        ids[1]: [row("3", new), row("4", old, name="windows-kb890830-x64-v5.147.exe")],   # not counted
    })
    got = client.get("/api/server-patches/summary").get_json()
    assert got["loaded"] and got["servers"] == len(ids)
    assert (got["outstanding"], got["overdue"], got["failed"]) == (3, 1, 1)
    assert (got["servers_behind"], got["servers_overdue"], got["overdue_days"]) == (2, 1, 30)


def test_each_pull_records_a_history_point_for_the_trend(estate, fake_secrets):
    server._refresh_manageengine()
    _, hist = cache.load("history")
    point = hist[-1]["manageengine"]
    assert set(point) == {"servers", "outstanding", "overdue", "failed", "servers_behind", "servers_overdue"}
    assert point["servers"] == 4


def test_a_stored_pull_is_recounted_by_todays_rule(estate, fake_secrets, client):
    """A pull stored before the removal tool stopped counting still shows the
    new figures: the flag is re-read, not trusted."""
    server._refresh_manageengine()
    _, patches = cache.load("manageengine_patches")
    patches["1"].append({"id": "99", "name": "windows-kb890830-x64-v5.147.exe", "kb": "KB890830",
                         "type": "Security Updates", "counted": True, "severity": "low", "status": "missing",
                         "released": "2026-11-10T00:00:00+00:00", "error": None})
    cache.save("manageengine_patches", patches)
    one = client.get("/api/manageengine/host?name=SRV-A").get_json()
    assert one["counts"]["missing"] == 1 and one["uncounted"] == 1
    assert not next(p for p in one["patches"] if p["id"] == "99")["counted"]
    assert not any("kb890830" in r["patch"] for r in client.get("/api/server-patches").get_json()["patches"])


def test_posture_lists_ask_for_a_slice_of_the_server_rows(estate, fake_secrets, client):
    """Posture's pop-ups: ?status=failed for the failed installs,
    ?min_days=30 for the patches out 30 days or more. A reboot is not a patch,
    so it is left out of either slice."""
    import datetime as dt

    server._refresh_manageengine()
    _, data = cache.load("manageengine")
    ids = [s["resource_id"] for s in data["systems"]]
    data["systems"][0]["reboot_pending"] = True
    cache.save("manageengine", data)
    now = dt.datetime.now(dt.timezone.utc)
    old = (now - dt.timedelta(days=45)).isoformat()
    new = (now - dt.timedelta(days=3)).isoformat()
    row = lambda i, rel, status="missing": {   # noqa: E731
        "id": i, "name": f"windows-kb51310{i}.msu", "kb": f"KB{i}", "type": "Security Updates", "counted": True,
        "severity": "important", "status": status, "released": rel, "error": None}
    cache.save("manageengine_patches", {ids[0]: [row("1", old), row("2", new, "failed")], ids[1]: [row("3", new)]})

    every = client.get("/api/server-patches").get_json()["patches"]
    failed = client.get("/api/server-patches?status=failed").get_json()["patches"]
    out30 = client.get("/api/server-patches?min_days=30").get_json()["patches"]
    reboots = [r for r in every if r["status"] == "reboot"]
    assert reboots and len(every) == 3 + len(reboots)
    assert [r["kb"] for r in failed] == ["KB2"]
    assert [r["kb"] for r in out30] == ["KB1"]
    # The slice agrees with the summary Posture's figure comes from.
    summary = client.get("/api/server-patches/summary").get_json()
    assert (summary["failed"], summary["overdue"]) == (len(failed), len(out30))
