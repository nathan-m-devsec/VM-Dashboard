"""CrowdStrike belongs on every full operating system:
Windows, Mac and Linux. Until then Coverage flagged only Windows and Mac, and
109 Linux machines Rapid7 sees had no sensor and no flag (725 -> 834)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "app/templates/vm/coverage.html").read_text(encoding="utf-8")


def _wants():
    src = re.search(r"const csWants = \(a\) => /(.+?)/i\.test", PAGE).group(1)
    return re.compile(src, re.I)


def test_every_full_os_rapid7_names_needs_a_sensor():
    wants = _wants()
    # How Rapid7 names them in this estate, and the common others.
    for os_ in ("Microsoft Windows Server 2019 Standard Edition", "Microsoft Windows 11 Enterprise",
                "Apple macOS 14.5", "Mac OS X", "Enterprise Linux 8.10", "Linux AMI 2018.03",
                "Fedora Core Linux 39", "LINUX", "Linux 5.15", "Amazon Linux 2023",
                "Ubuntu 22.04", "Debian 12", "CentOS 7", "Red Hat Enterprise Linux 9",
                "SUSE Linux Enterprise Server 15", "Rocky 9", "AlmaLinux 9"):
        assert wants.search(os_), os_


def test_appliances_are_not_full_operating_systems():
    wants = _wants()
    for os_ in ("Cisco Adaptive Security Appliance", "VMware ESXi 8.0", "Cisco IOS", "FortiOS", ""):
        assert not wants.search(os_), os_


def test_each_case_says_what_it_is():
    # A server may carry Cloud Ops' sensor, which the Workplace IT CID cannot see.
    assert "none: ['bad', 'No sensor', kindOf(a) === 'server' ? CS_CLOUDOPS" in PAGE
    assert ": 'A full operating system (Windows, Mac or Linux) with no CrowdStrike sensor" in PAGE
    assert "notin: ['na', 'Not expected', 'A network device or appliance" in PAGE
    # No OS on record: not known, so noted but not counted as missing.
    assert "noos: ['off', 'No sensor', 'Rapid7 records no operating system" in PAGE
    assert "['none', 'found'].includes(csState(a))" in PAGE
    assert ">Windows, Mac or Linux machine, no sensor in Workplace IT's CrowdStrike<" in PAGE
