"""The VM pages' Rapid7 asset records come from the console.

Not from the Insight cloud API: the estate sweep already reads every console
asset record, so it writes them; the only Rapid7 credential is the console's.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.jobs import inventory

RECORDS = [
    ("Rapid7 Insight Agents", {
        "id": 101, "hostName": "acmeuk-lap-demo-001", "ip": "10.0.0.1",
        "osFingerprint": {"family": "Windows", "type": "Workstation", "product": "Windows 11",
                          "vendor": "Microsoft"},
        "vulnerabilities": {"critical": 3, "severe": 4, "moderate": 1, "total": 8, "exploits": 0},
        "riskScore": 1200.0, "ids": [{"id": "HW-1", "source": "CSPRODUCT"}],
        "history": [{"type": "AGENT-IMPORT", "date": "2026-11-13T07:00:00Z"}],
        "software": [{"vendor": "Google", "product": "Chrome", "version": "157.0.8103.50"}]}),
    ("Demo Internal - Gateway", {
        "id": 102, "hostName": "jump-01", "ip": "10.0.0.2",
        "osFingerprint": {"family": "Linux", "type": "Server", "product": "Ubuntu Linux",
                          "vendor": "Ubuntu"},
        "vulnerabilities": {"critical": 0, "severe": 1, "moderate": 0, "total": 1},
        "riskScore": 10.0, "ids": [], "history": [{"type": "SCAN", "date": "2026-11-12T22:00:00Z"}]}),
]
TAGS = [{"id": 1, "name": "Billing", "type": "owner"}, {"id": 2, "name": "High", "type": "criticality"},
        {"id": 3, "name": "DATACENTRE", "type": "location"}, {"id": 4, "name": "Whatever", "type": "custom"},
        {"id": 5, "name": "DBA", "type": "owner"}]
MEMBERS = {1: [101, 102, 103], 2: [101], 3: [101], 4: [101, 102], 5: [102]}


class _Resp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


class _Client:
    def __init__(self):
        self.asked = []

    def get(self, path, **_):
        self.asked.append(path)
        if path.startswith("/api/3/tags?"):
            return _Resp({"resources": TAGS})
        tag = int(path.split("/")[4])
        return _Resp({"resources": [{"id": i} for i in MEMBERS[tag]]})

    def close(self):
        pass


@pytest.fixture
def sweep(monkeypatch, tmp_path):
    client = _Client()
    published = []
    monkeypatch.setattr(inventory, "build_client", lambda: client)
    monkeypatch.setattr(inventory, "preflight", lambda c, strict=True, reference=None: {
        "assets_visible": 2, "sites_visible": 2, "full_visibility": True})
    monkeypatch.setattr(inventory, "iter_site_assets", lambda c, max_pages=None, on_progress=None: iter(RECORDS))
    monkeypatch.setattr(inventory, "publish_exposure", lambda records: (
        published.append(records) or {"count": len(records)}))
    engine = create_engine(f"sqlite:///{tmp_path / 'i.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s, published, client


def test_a_full_sweep_writes_one_record_per_console_asset(sweep):
    session, published, client = sweep
    summary = inventory.run(session)
    [records] = published
    by_host = {r["host_name"]: r for r in records}
    lap, jump = by_host["acmeuk-lap-demo-001"], by_host["jump-01"]
    assert (lap["owner"], lap["criticality"], lap["location"], lap["site"]) == (
        "Billing", "High", ["DATACENTRE"], "Rapid7 Insight Agents")
    assert (lap["critical_vulns"], lap["risk_score"], lap["os_type"]) == (3, 1200, "Workstation")
    # No location tag: the site stands in, as the cloud's SITE tag did.
    # Owned by Billing (3 machines) and DBA (1): the more specific tag wins.
    assert (jump["owner"], jump["criticality"], jump["location"]) == (
        "DBA", None, ["Demo Internal - Gateway"])
    assert summary["exposure_cache"] == {"count": 2}
    # Owner, criticality and location tags only; custom tags are not asked for.
    assert not any(p.startswith("/api/3/tags/4/") for p in client.asked)


def test_a_partial_sweep_leaves_the_asset_records_alone(sweep):
    """max_pages: part of the estate, which would shrink every VM page."""
    session, published, _ = sweep
    summary = inventory.run(session, max_pages=1)
    assert published == [] and "exposure_cache" not in summary


def test_a_failed_write_is_reported_and_the_estate_still_stored(sweep, monkeypatch):
    session, _, _ = sweep

    def boom(records):
        raise OSError("disk full")
    monkeypatch.setattr(inventory, "publish_exposure", boom)
    summary = inventory.run(session)
    assert summary["hosts_stored"] == 2 and "disk full" in summary["exposure_cache"]["error"]


def test_unreadable_tags_leave_the_fields_empty_not_the_sweep_failed():
    class Down:
        def get(self, path, **_):
            raise RuntimeError("console down")
    assert inventory.build_tag_index(Down()) == {}


def test_the_drawer_takes_the_console_id_and_an_old_cloud_id():
    import sys

    from app.vm_mount import VM_DIR
    if str(VM_DIR) not in sys.path:
        sys.path.append(str(VM_DIR))
    import rapid7_console

    class S:
        def __init__(self):
            self.urls = []

        def get(self, url, **_):
            self.urls.append(url)
            return type("R", (), {"status_code": 200, "json": lambda self: {"id": int(url.rsplit("/", 1)[1])}})()

    for given, want in (("81001", 81001), (81001, 81001),
                        ("00000000-0000-4000-8000-0000000000a1-default-asset-25088", 25088)):
        s = S()
        assert rapid7_console._find_asset_id(s, "https://c/api/3", asset_id=given) == want
        assert s.urls == [f"https://c/api/3/assets/{want}"]
