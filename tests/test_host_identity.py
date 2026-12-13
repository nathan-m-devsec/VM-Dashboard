"""What names a machine, and what does not.

Two changes and one deliberate NON-change:

  * A host reporting "localhost" was going onto the board under that name. It
    is true of every machine and identifies none of them.
  * MAC addresses are now collected - they are useful evidence about a host.
  * MAC is NOT used to merge hostnames, and must not be. See the last section.
"""
from __future__ import annotations

import pytest

from app.jobs.inventory import NON_IDENTIFYING, _hostname_of, _mac_of, asset_rows


# ------------------------------------------------------------- naming a host


def test_a_real_hostname_is_used():
    assert _hostname_of({"id": 1, "hostName": "SRV-PROD-01"}) == "SRV-PROD-01"


@pytest.mark.parametrize("name", sorted(NON_IDENTIFYING))
def test_a_name_that_identifies_nothing_falls_through_to_the_address(name):
    assert _hostname_of({"id": 1, "hostName": name, "ip": "10.0.0.9"}) == "10.0.0.9"


def test_case_does_not_smuggle_a_placeholder_through():
    assert _hostname_of({"id": 1, "hostName": "LOCALHOST", "ip": "10.0.0.9"}) == "10.0.0.9"


def test_a_real_alternate_name_beats_the_address():
    """The console often carries several names per asset, so a machine whose
    primary name is a placeholder can still land under a usable one."""
    record = {"id": 1, "hostName": "localhost",
              "hostNames": [{"name": "localhost"}, {"name": "web-prod-01"}],
              "ip": "10.0.0.9"}
    assert _hostname_of(record) == "web-prod-01"


def test_with_no_name_and_no_address_the_console_id_is_used():
    """Unique and joinable, which a blank is not."""
    assert _hostname_of({"id": 4242}) == "asset-4242"


def test_whitespace_is_not_a_name():
    assert _hostname_of({"id": 7, "hostName": "   ", "ip": "10.0.0.7"}) == "10.0.0.7"


# ------------------------------------------------------------ reading the MAC


@pytest.mark.parametrize("value", [
    "00:1A:2B:3C:4D:5E", "001A2B3C4D5E", "00-1a-2b-3c-4d-5e", "00:1a:2b:3c:4d:5e",
])
def test_every_spelling_of_one_nic_normalises_to_one_identity(value):
    """Two spellings of the same NIC must not look like two machines."""
    assert _mac_of({"mac": value}) == "00:1a:2b:3c:4d:5e"


def test_the_address_list_is_used_when_there_is_no_top_level_mac():
    record = {"addresses": [{"ip": "10.0.0.1", "mac": "AA:BB:CC:DD:EE:FF"}]}
    assert _mac_of(record) == "aa:bb:cc:dd:ee:ff"


def test_no_mac_is_none_rather_than_a_guess():
    assert _mac_of({}) is None
    assert _mac_of({"mac": "", "addresses": []}) is None


def test_an_unrecognisable_value_is_kept_but_not_passed_off_as_normalised():
    assert _mac_of({"mac": "not-a-mac"}) == "not-a-mac"


def test_the_mac_reaches_the_stored_row():
    rows = asset_rows({"id": 1, "hostName": "H", "mac": "00:1A:2B:3C:4D:5E",
                       "software": [{"product": "Chrome", "version": "1"}]}, None, "S")
    assert rows[0]["mac_address"] == "00:1a:2b:3c:4d:5e"


# ------------------- why the MAC is NOT used to decide machine identity


def test_the_disambiguator_still_splits_on_address_not_on_mac():
    """A deliberate non-change, and the measurement behind it.

    MAC looks like the principled identity for a host - an IP is leased and a
    hostname is a label. In THIS estate it is not: 9 MACs cover 53 hostnames,
    and 39 of those sit behind two Microsoft Hyper-V addresses (OUI 00:15:5d),
    with the rest on VMware (00:50:56) and cloud-assigned locally-administered
    addresses. Hypervisors hand out MACs from a pool, so collisions between
    genuinely distinct VMs are expected and mean nothing.

    Merging hostnames by MAC would therefore have collapsed 31 distinct Hyper-V
    VMs into one host - wrong, and in the dangerous direction: a smaller estate
    hides machines from every coverage figure on the board.

    Of the 70 addresses carrying several hostnames, 65 have DIFFERENT MACs, so
    they are distinct machines sharing an address through DHCP reuse or NAT.
    Keeping them separate is correct.
    """
    from app.jobs import inventory
    import inspect

    source = inspect.getsource(inventory._disambiguate_hostnames)
    assert "ip_address" in source
    # The field name, not the substring: "mac" also lives inside "machine".
    assert "mac_address" not in source, (
        "host identity must not key on MAC - virtual NIC pools collide, so "
        "merging on it would fold distinct Hyper-V VMs into one host"
    )
