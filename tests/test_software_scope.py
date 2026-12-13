"""What the Software register leaves out by default.

It hides OS packages -- a distro vendor's packages, patched with the OS -- and
recognised them by vendor name alone. The same vendor names publish ordinary
applications, so the register was hiding 22 third-party products installed on
Windows and Mac machines: the AWS CLI, the CloudWatch agent, Rancher Desktop
on 43 laptops. A distro vendor's product is now an OS package only where it is
found on Linux hosts alone.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.software_scope import in_scope, is_non_linux_os

WIN = "Microsoft Windows Server 2022 Datacenter Edition"
MAC = "Apple macOS 26.7"
LINUX = "Ubuntu Linux 24.04"


@pytest.mark.parametrize("os_release, expected", [
    (WIN, True), ("Microsoft Windows 11 Enterprise Edition", True), (MAC, True),
    ("Mac OS X 15.7.7", True), (LINUX, False), ("Amazon Linux 2023", False),
    ("Red Hat Enterprise Linux 9", False), (None, False), ("", False),
])
def test_what_counts_as_not_linux(os_release, expected):
    assert is_non_linux_os(os_release) is expected


def test_a_distro_vendors_product_is_third_party_once_it_is_found_beyond_linux():
    assert not in_scope("Ubuntu", "systemd")
    assert not in_scope("Amazon Web Services", "AWS Command Line Interface v2")
    assert in_scope("Amazon Web Services", "AWS Command Line Interface v2", linux_only=False)
    assert in_scope("SUSE", "Rancher Desktop", linux_only=False)


def test_windows_in_box_components_stay_out_whatever_the_host():
    assert not in_scope("Microsoft", "Microsoft.LockApp", linux_only=False)
    assert in_scope("Microsoft", "Visual Studio Code", linux_only=False)


@pytest.fixture
def register(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from app.db import Base, get_session
    from app.main import app
    from app.models import Asset
    from app.routes import software

    engine = create_engine(f"sqlite:///{tmp_path / 'r.db'}")
    Base.metadata.create_all(engine)
    s = Session(engine)

    def row(host, os_release, vendor, product):
        s.add(Asset(hostname=host, site="UK", plane="corporate", vendor=vendor, product=product,
                    version="1", source_system="rapid7-console-uk", os_release=os_release))

    row("srv-linux-01", LINUX, "Ubuntu", "systemd")                     # OS package
    row("srv-linux-02", None, "Ubuntu", "openssl")                      # OS unknown: still an OS package
    row("srv-linux-01", LINUX, "Amazon", "amazon-ssm-agent")            # Linux only: OS package
    row("srv-win-01", WIN, "Amazon Web Services", "AWS Command Line Interface v2")
    row("srv-linux-01", LINUX, "Amazon Web Services", "AWS Command Line Interface v2")
    row("lap-mac-01", MAC, "SUSE", "Rancher Desktop")
    row("lap-win-01", WIN, "Microsoft", "Microsoft.LockApp")            # in-box component
    row("lap-win-01", WIN, "Google", "Chrome")
    s.commit()

    monkeypatch.setattr(software, "_AGG_CACHE", {})
    monkeypatch.setattr(software, "_sweep_paths", lambda: {})
    app.dependency_overrides[get_session] = lambda: s
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_session, None)
        s.close()


def test_the_register_shows_third_party_software_wherever_it_runs(register):
    rows = {r["product"]: r for r in register.get("/api/software").json()["products"]}
    assert set(rows) == {"AWS Command Line Interface v2", "Rancher Desktop", "Chrome"}
    # Counted on every host it is on, the Linux one included.
    assert rows["AWS Command Line Interface v2"]["hosts"] == 2


def test_ticking_include_os_packages_still_shows_everything(register):
    names = {r["product"] for r in register.get("/api/software?include_os=true").json()["products"]}
    assert {"systemd", "openssl", "amazon-ssm-agent", "Microsoft.LockApp"} <= names
