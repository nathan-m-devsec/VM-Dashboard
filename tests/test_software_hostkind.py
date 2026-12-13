"""Host kind. The contract that matters is: only an OS can say "server".

`host_kind` is a twin of `hostKind` in app/static/vm.js. These tests pin the
decision, not the regexes, so an edit that changes an answer fails here and has
to be made in the JS as well.
"""
from __future__ import annotations

import itertools

import pytest

from app.core.software_hostkind import host_kind

# Neither of these can help a classification along. PLAIN says nothing about
# being a laptop, so an answer given for it came from the OS or from nothing.
# LAPTOP is a name that WOULD promote it, so an answer other than "endpoint"
# given for it came from the OS overruling the name.
PLAIN = "DEMO-AUTOMATION-05"
LAPTOP = "ACMEUK-LAP-DEMO-123"

# "No OS on record" arrives as either, depending on which side of the join the
# caller is on.
NO_OS = [None, ""]

# Names that look like servers, or like nothing. None of them may ever be
# classified as a server on the strength of the name.
SERVER_LOOKING_NAMES = [
    "DEMO-AUTOMATION-05",
    "ACMEUK-SQL-DEMO-01",
    "ACMEUK-SRV-DEMO-01",
    "SERVER01",
    "DC01.acme.test",
    "linux-build-03",
    "ubuntu-runner",
    "DEMO-MACRO-SRV-01",
]


# ---------------------------------------------------------------- the OS decides


@pytest.mark.parametrize(
    "os_release",
    [
        "Microsoft Windows 10 Enterprise",
        "Windows 10 Pro",
        "Microsoft Windows 11 Pro",
        "Windows 11 Enterprise",
        "macOS 14.4",
        "Apple macOS Sonoma 14.5",
        "Mac OS X 10.15.7",
    ],
)
def test_windows_10_and_11_and_macos_are_endpoints(os_release):
    """PLAIN, so the OS is the only thing that can have said it."""
    assert host_kind(PLAIN, os_release) == "endpoint"


@pytest.mark.parametrize(
    "os_release",
    [
        "Windows Server 2019 Standard",
        "Microsoft Windows Server 2022 Datacenter",
        "Ubuntu 22.04.3 LTS",
        "Red Hat Enterprise Linux 8.6",
        "CentOS Linux 7",
        "Debian GNU/Linux 12",
        "Linux",
        "Amazon Linux 2",
    ],
)
def test_server_and_linux_operating_systems_are_servers(os_release):
    assert host_kind(PLAIN, os_release) == "server"


def test_windows_server_is_a_server_even_though_it_says_windows():
    """The endpoint rule wants Windows 10 or 11, not the word Windows.

    LAPTOP, so a rule that matched on "windows" alone, or let the name promote
    it, would say endpoint.
    """
    assert host_kind(LAPTOP, "Windows Server 2019 Standard") == "server"
    assert host_kind(PLAIN, "Microsoft Windows Server 2022 Datacenter") == "server"


@pytest.mark.parametrize("os_release", ["macOS Server 5.4", "Windows 10 Server"])
def test_a_desktop_match_that_also_says_server_is_a_server(os_release):
    """The endpoint rule is "desktop OS AND NOT server".

    These match the first half. Endpoint is asked first, so with no guard on
    the second half they would come back as endpoints.
    """
    assert host_kind(PLAIN, os_release) == "server"


@pytest.mark.parametrize(
    "os_release",
    [
        "Windows 10 (WSL: Ubuntu 22.04)",
        "macOS 14 (Red Hat VM)",
        "Windows 11 Debian",
    ],
)
def test_endpoint_is_asked_before_server(os_release):
    """These match BOTH vocabularies and do not say "server", so nothing else
    separates them. Endpoint wins; swap the order and every one flips."""
    assert host_kind(PLAIN, os_release) == "endpoint"


def test_a_laptop_name_outranks_a_linux_os():
    """An ACMEIE-LAPxxx name is an endpoint, as is anything with laptop in its
    name. DemoUser-Laptop and AKM-Laptop run Linux, so the OS alone would call them
    servers: the name has to outrank a Linux OS that does not say server."""
    assert host_kind(LAPTOP, "Ubuntu 22.04.3 LTS") == "endpoint"
    assert host_kind("ACMEIE-LAP-DEMO-042", "Linux 6.8") == "endpoint"
    assert host_kind("DemoUser-Laptop", "Linux 6.8") == "endpoint"
    assert host_kind("akm-laptop", "Enterprise Linux 9.4") == "endpoint"
    assert host_kind("Demo-MacBook-01", "Red Hat Enterprise Linux 8.6") == "endpoint"


def test_an_os_that_says_server_outranks_the_name():
    assert host_kind(LAPTOP, "Microsoft Windows Server 2019") == "server"
    assert host_kind("DemoUser-Laptop", "Ubuntu Server 22.04") == "server"


def test_laptop_must_be_in_the_host_part_of_the_name():
    assert host_kind("srv01.laptop.acme.test", "Linux 6.8") == "server"
    assert host_kind("LAPTOPS-FILESRV", "Linux 6.8") == "endpoint"   # says laptop: the user's rule


@pytest.mark.parametrize(
    "os_release",
    [
        "WINDOWS 11",
        "windows 10",
        "MACOS 14",
        "mac os x",
        "MAC OS X",
    ],
)
def test_endpoint_os_matching_ignores_case(os_release):
    assert host_kind(PLAIN, os_release) == "endpoint"


@pytest.mark.parametrize(
    "os_release",
    [
        "WINDOWS SERVER 2019",
        "windows server 2016",
        "MACOS SERVER",
        "UBUNTU 22.04",
        "RED HAT ENTERPRISE LINUX",
        "red hat",
        "CENTOS",
        "centos",
        "DEBIAN",
        "LINUX",
    ],
)
def test_server_os_matching_ignores_case(os_release):
    assert host_kind(PLAIN, os_release) == "server"


# ---------------------------------------------------------------- the name, as a fallback


@pytest.mark.parametrize("os_release", NO_OS)
@pytest.mark.parametrize(
    "hostname",
    [
        "ACMEUK-LAP-DEMO-123",
        "ACMENA_DSK-DEMO-01",
        "ACMEIE-LAP-DEMO-07",
        "ACMEUKLAP-DEMO-01",
        "ACMEUK-DSK-DEMO-12",
        "acmeuk-lap-demo-123",
        "AcmeUk-Lap-demo-123",
    ],
)
def test_with_no_os_an_org_laptop_or_desktop_name_is_an_endpoint(hostname, os_release):
    """UK, North America and Ireland all have laptops; the separator is optional."""
    assert host_kind(hostname, os_release) == "endpoint"


@pytest.mark.parametrize("os_release", NO_OS)
@pytest.mark.parametrize(
    "hostname",
    [
        "Demo-MacBook-01",
        "MACBOOK-AIR-07",
        "demo-macbook-01",
        "MACBOOK",
        "Demo-MacBook-É02",
    ],
)
def test_with_no_os_a_macbook_name_is_an_endpoint(hostname, os_release):
    """The fallback handles internationalized MacBook names without OS data."""
    assert host_kind(hostname, os_release) == "endpoint"


@pytest.mark.parametrize("os_release", NO_OS)
@pytest.mark.parametrize("hostname", ["demo-imac-01", "iMac", "IMAC-04", "demo-imac-02"])
def test_with_no_os_an_imac_name_is_an_endpoint(hostname, os_release):
    assert host_kind(hostname, os_release) == "endpoint"


@pytest.mark.parametrize(
    "hostname",
    [
        "SITE-PRIMACY-DB01",  # imac inside a longer word
        "imac01",  # runs straight on into digits
        "ACMEUK-SQL-DEMO-01",  # acme + site code, but not lap or dsk
        "ACMEUKR-LAP-DEMO-1",  # three letters where the site code has two
        "ACME-LAP-DEMO-01",  # no site code at all
        "XACMEUK-LAP-DEMO-01",  # the acme rule is anchored to the start of the name
        "DEMO-MACRO-SRV-01",  # a server that a looser mac rule took for a Mac
        "LAP",
    ],
)
def test_a_name_that_only_resembles_an_endpoint_name_is_not_one(hostname):
    assert host_kind(hostname, None) == "unknown"


def test_imac_needs_a_word_boundary_that_javascript_would_also_see():
    """JS `\\b` is ASCII-only: a letter like Å after "iMac" is not a word
    character to it, so there IS a boundary. Python's default is Unicode and
    would see none, quietly disagreeing with the browser on non-ASCII names."""
    assert host_kind("iMacÅ-demo", None) == "endpoint"
    assert host_kind("iMacé", None) == "endpoint"


def test_the_site_code_in_an_org_name_must_be_ascii_letters():
    assert host_kind("ACMEÆØ-LAP01", None) == "unknown"


# ---------------------------------------------------------------- fully-qualified names


@pytest.mark.parametrize("os_release", NO_OS)
@pytest.mark.parametrize(
    "hostname",
    [
        "ACMEUK-LAP-DEMO-123.acme.test",
        "acmeuk-lap-demo-123.corp.example.com",
        "demo-macbook-01.test",
        "IMAC.acme.test",
    ],
)
def test_a_fully_qualified_name_is_judged_on_its_host_part(hostname, os_release):
    assert host_kind(hostname, os_release) == "endpoint"


@pytest.mark.parametrize(
    "hostname",
    [
        "srv.imac.local",
        "srv.macbook.acme.test",
        "demo-automation-05.acme.test",
        "db01.acmeuk-lap-demo-123.acme.test",
    ],
)
def test_a_domain_label_cannot_promote_a_host(hostname):
    """Only the part before the first dot is tested. `.*imac\\b` would happily
    match across a dot, so the split has to happen first."""
    assert host_kind(hostname, None) == "unknown"


def test_a_fully_qualified_name_does_not_change_what_the_os_says():
    assert host_kind("ACMEUK-LAP-DEMO-123.acme.test", "Ubuntu Server 22.04.3 LTS") == "server"
    assert host_kind("ACMEUK-LAP-DEMO-123.acme.test", "Ubuntu 22.04.3 LTS") == "endpoint"
    assert host_kind("demo-automation-05.acme.test", "Windows 11 Pro") == "endpoint"


# ---------------------------------------------------------------- the asymmetry


@pytest.mark.parametrize("os_release", NO_OS)
@pytest.mark.parametrize("hostname", SERVER_LOOKING_NAMES)
def test_a_server_looking_name_with_no_os_is_unknown_not_server(hostname, os_release):
    """The asymmetry. The name can promote to endpoint and nothing else.

    "Not a laptop name" is every other machine in the estate, so calling it a
    server would turn a guess into a finding. DEMO-AUTOMATION-05 with no OS must stay
    'unknown'.
    """
    assert host_kind(hostname, os_release) == "unknown"


@pytest.mark.parametrize(
    "os_release",
    [
        None,
        "",
        "FreeBSD 13",
        "Windows 7 Professional",
        "Cisco IOS XE 17.3",
        "macOS 14.4",
        "Windows 11 Pro",
    ],
)
def test_no_name_can_ever_produce_a_server(os_release):
    """The OS values here are ones that do not classify as a server, so if
    'server' comes back it came from the name.

    Fails if the name rule is ever given a way to say server - which is how a
    "helpful" srv/sql/dc pattern would look when someone adds it.
    """
    names = SERVER_LOOKING_NAMES + [LAPTOP, "Demo-MacBook-01", "demo-imac-01", "", "x"]
    for name in names:
        assert host_kind(name, os_release) != "server", (name, os_release)


def test_the_only_route_to_server_is_the_os():
    """Same fact from the other side: hold the OS fixed and vary every name."""
    names = SERVER_LOOKING_NAMES + [LAPTOP, "Demo-MacBook-01", "demo-imac-01", ""]
    assert {host_kind(n, "Ubuntu Server 22.04.3 LTS") for n in names} == {"server"}
    # A Linux OS that does not say "server" is one only when the name is not a laptop's.
    assert {host_kind(n, "Ubuntu 22.04.3 LTS") for n in SERVER_LOOKING_NAMES} == {"server"}
    assert "server" not in {host_kind(n, None) for n in names}


# ---------------------------------------------------------------- other vs unknown


@pytest.mark.parametrize(
    "os_release",
    [
        "FreeBSD 13",
        "Windows 7 Professional",
        "Windows 8.1",
        "Cisco IOS XE 17.3",
        "VMware ESXi 7.0.3",
    ],
)
def test_an_os_that_matches_neither_family_is_other(os_release):
    assert host_kind(PLAIN, os_release) == "other"


@pytest.mark.parametrize("os_release", NO_OS)
def test_no_os_and_no_name_match_is_unknown(os_release):
    assert host_kind(PLAIN, os_release) == "unknown"


def test_other_and_unknown_are_different_answers():
    """Same name, so the only difference is whether we HAVE an OS. 'other' is
    a finding about the host; 'unknown' is a gap in our data. Merging them
    reports one as the other."""
    identified = host_kind(PLAIN, "FreeBSD 13")
    missing = host_kind(PLAIN, None)
    assert identified == "other"
    assert missing == "unknown"
    assert identified != missing
    assert host_kind(PLAIN, "") == missing


def test_the_name_still_promotes_when_the_os_is_on_record_but_unrecognised():
    """The name rule is not gated on the OS being absent. An OS that names
    neither family has said nothing, so the name is the best evidence left, as
    in the JS. Otherwise an unmigrated Acme laptop on Windows 7 is 'other'."""
    assert host_kind(LAPTOP, "Windows 8.1") == "endpoint"
    assert host_kind(LAPTOP, "Windows 7 Professional") == "endpoint"
    assert host_kind("demo-imac-01", "Windows 8.1") == "endpoint"


def test_a_whitespace_only_os_counts_as_on_record():
    """Mirrors the JS, where "   " is truthy. Callers should strip, and if this
    is ever changed to strip here it has to change in vm.js too."""
    assert host_kind(PLAIN, "   ") == "other"
    assert host_kind(LAPTOP, "   ") == "endpoint"


# ---------------------------------------------------------------- degenerate input


def test_a_missing_hostname_leaves_the_os_to_decide():
    assert host_kind("", None) == "unknown"
    assert host_kind("", "Windows 11 Pro") == "endpoint"
    assert host_kind("", "Ubuntu 22.04.3 LTS") == "server"
    assert host_kind("", "FreeBSD 13") == "other"


def test_a_none_hostname_is_treated_as_empty():
    """The JS is `String(host || '')`; a join with no hostname must not raise."""
    assert host_kind(None, None) == "unknown"  # type: ignore[arg-type]
    assert host_kind(None, "FreeBSD 13") == "other"  # type: ignore[arg-type]


def test_a_line_break_inside_a_name_does_not_join_two_halves_into_a_match():
    """JS `.` refuses \\r, U+2028 and U+2029 as well as \\n; Python's refuses
    only \\n. A stray CR from a CRLF export must not change the answer."""
    assert host_kind("A\rMACBOOK", None) == "unknown"
    assert host_kind("A\u2028MACBOOK", None) == "unknown"
    assert host_kind("A\u2029iMac", None) == "unknown"
    assert host_kind("A\nMACBOOK", None) == "unknown"
    # a trailing one is harmless: nothing has to match after the keyword
    assert host_kind("ACMEUK-LAP-DEMO-123\r", None) == "endpoint"
    assert host_kind("MACBOOK\r", None) == "endpoint"


def test_the_name_is_not_trimmed_before_it_is_tested():
    """Unlike the short name used for the OS lookup. Same in the JS."""
    assert host_kind(" ACMEUK-LAP-DEMO-01", None) == "unknown"
    assert host_kind("ACMEUK-LAP-DEMO-01 ", None) == "endpoint"


# ---------------------------------------------------------------- the answer's shape


def test_the_answer_is_always_one_of_the_four_kinds_and_all_four_occur():
    names = [PLAIN, LAPTOP, "demo-imac-01", "", "ACMEUK-LAP-DEMO-123.acme.test"]
    oses = [None, "", "Windows 11 Pro", "macOS Server 5.4", "Ubuntu 22.04", "FreeBSD 13"]
    seen = {host_kind(n, o) for n, o in itertools.product(names, oses)}
    assert seen == {"endpoint", "server", "other", "unknown"}
