"""Display tidy-up.

1. "By product" listed the packages of one product as products: "Linux Kernel
   12, Linux Kernel-Core 12, Linux Kernel-Modules 12" - the same 12 hosts.
2. The KEV banner's Plane column read the raw word "both".
3. "Php" and "Apple Macos" on the banner, for PHP and macOS.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from app.core.confidence import AssetView, _by_product
from app.core.matching import display_name, product_key, products_match, vendor_key

NOW = datetime.now(timezone.utc).replace(tzinfo=None)
ROOT = Path(__file__).resolve().parent.parent


def host(name, vendor, product):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor=vendor, product=product,
                     version="1", last_scanned_at=NOW, agent_present=True, credentialed_scan=True)


def by_product(rows):
    return _by_product(rows).get("affected_hosts_by_product")


# ------------------------------------------------------------ 1. sub-packages

def test_a_products_own_packages_are_one_product():
    rows = [host(h, "Linux", p) for h in ("h1", "h2")
            for p in ("kernel", "kernel-core", "kernel-modules", "kernel-modules-core")]
    assert by_product(rows) is None        # one product: no breakdown at all
    rows += [host("h3", "Linux", "runc"), host("h4", "Linux", "runc"), host("h5", "Linux", "runc")]
    assert by_product(rows) == "Linux runc 3, Linux Kernel 2"


def test_hosts_are_counted_once_per_product_not_per_package():
    rows = [host("h1", "Linux", "NetworkManager"), host("h1", "Linux", "NetworkManager-tui"),
            host("h2", "Linux", "NetworkManager-wifi"), host("h3", "Linux", "conmon")]
    assert by_product(rows) == "Linux NetworkManager 2, Linux conmon 1"


def test_a_shared_prefix_alone_does_not_make_one_product():
    # No "python3" package owns these: urllib3 and pip are two products.
    rows = [host("h1", "Linux", "python3-urllib3"), host("h2", "Linux", "python3-pip-wheel")]
    assert by_product(rows) == "Linux python3-pip-wheel 1, Linux python3-urllib3 1"


def test_other_vendors_and_products_stay_apart():
    rows = [host("t1", "Apache", "Tomcat"), host("t2", "Apache", "Tomcat"),
            host("n1", "Microsoft", ".NET"), host("n1", "Microsoft", "ASP.NET")]
    assert by_product(rows) == "Apache Tomcat 2, Microsoft .NET 1, Microsoft ASP.NET 1"
    rows = [host(f"w{i}", "OpenSSL Project", "OpenSSL") for i in range(3)] + \
           [host("l1", "Linux", p) for p in ("openssl", "openssl-libs", "openssl-devel")]
    assert by_product(rows) == "OpenSSL 3, Linux OpenSSL 1"


# ------------------------------------------------------------ 2. the plane label

def test_the_banner_names_both_planes():
    js = (ROOT / "app" / "static" / "look.js").read_text(encoding="utf-8")
    assert "both: 'Corporate + product'" in js


# ------------------------------------------------------------ 3. spelled as they are

def test_php_and_macos_are_spelled_as_they_are():
    assert display_name("php", "php") == "PHP"
    assert display_name("apple", "macos") == "Apple macOS"
    assert display_name("Microsoft", ".NET") == "Microsoft .NET"


def test_dotnet_filed_lowercase_keeps_its_capitals():
    """NVD files ".net" lowercase: 25 CVEs read "Microsoft .Net"."""
    from app.core.matching import product_line

    assert display_name("microsoft", ".net framework") == "Microsoft .NET Framework"
    assert display_name("microsoft", "asp.net core") == "Microsoft ASP.NET Core"
    assert product_line("microsoft", ".net framework", [{"product": ".net framework"}, {"product": ".net"}]) == "Microsoft .NET"
    assert display_name("microsoft", "windows 10 1607") == "Microsoft Windows 10 1607"


def test_the_spelling_leaves_matching_alone():
    assert product_key("php") == product_key("PHP") == "php"
    assert vendor_key("php") == "php"
    assert product_key("macos") == "macos"
    assert products_match("macos", "Mac OS X")


def test_names_on_the_board_read_as_their_makers_spell_them():
    """The board's own names: every one as its maker spells it, not as title-casing leaves it."""
    assert display_name("oracle", "mysql server") == "Oracle MySQL Server"
    assert display_name("paloaltonetworks", "pan-os") == "Palo Alto Networks PAN-OS"
    assert display_name("paloaltonetworks", "globalprotect") == "Palo Alto Networks GlobalProtect"
    assert display_name("microsoft", "sharepoint server") == "Microsoft SharePoint Server"
    assert display_name("microsoft", "sql server 2022") == "Microsoft SQL Server 2022"
    assert display_name("microsoft", "entra id") == "Microsoft Entra ID"
    assert display_name("jetbrains", "intellij idea") == "JetBrains IntelliJ IDEA"
    assert display_name("oracle", "jd edwards enterpriseone crm foundation") == "Oracle JD Edwards EnterpriseOne CRM Foundation"
    assert display_name("fortinet", "fortiproxy") == "Fortinet FortiProxy"
    assert display_name("fortinet", "fortiadc") == "Fortinet FortiADC"
    assert display_name("fortinet", "FortiSIEM") == "Fortinet FortiSIEM"      # its own capitals kept


def test_ios_is_apples_unless_cisco_says_otherwise():
    assert display_name("cisco", "ios xe sd-wan") == "Cisco IOS XE SD-WAN"
    assert display_name("microsoft", "edge ios") == "Microsoft Edge iOS"


def test_respelling_leaves_the_keys_alone():
    for vendor, product in [("paloaltonetworks", "pan-os"), ("oracle", "mysql server"), ("fortinet", "fortiproxy")]:
        assert vendor_key(display_name(vendor, "")) == vendor_key(vendor)
        assert product_key(display_name("", product)) == product_key(product)
