"""Match supported Temurin and Azul builds to Java SE advisories and classify
distribution OpenJDK advisories as Java."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.collectors.base import RawItem
from app.core.confidence import (AssetIndex, AssetView, Confidence, CoverageIndex, CveView,
                                 _asset_verdict, resolve)
from app.core.matching import is_java_package, java_build_version, openjdk_component
from app.db import Base
from app.jobs.collect import (JAVA_PACKAGE_LABEL, _upsert_cve_from_extra,
                              relabel_java_packages)
from app.models import Cve

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def java(name, vendor, product, version, os_release="Microsoft Windows Server 2022"):
    return AssetView(hostname=name, site="UK", plane="corporate", vendor=vendor, product=product,
                     version=version, last_scanned_at=NOW, agent_present=True,
                     credentialed_scan=True, assessed_for_vulns=True, os_release=os_release)


# Oracle's record as NVD stores it: the last affected update on each line.
HOTSPOT = CveView(
    cve_id="CVE-2026-47021", vendor="oracle", product="jre", fixed_versions=[], cvss_score=7.4,
    description="Vulnerability in Oracle Java SE (component: Hotspot).",
    affected_ranges=[
        {"vendor": "oracle", "product": "jre", "start_including": "1.8.0", "end_including": "1.8.0.471"},
        {"vendor": "oracle", "product": "jre", "start_including": "17.0.0", "end_including": "17.0.16"},
        {"vendor": "oracle", "product": "jre", "start_including": "21.0.0", "end_including": "21.0.8"},
    ])


# ------------------------------------------------------------ the versions

@pytest.mark.parametrize("vendor,product,version,want", [
    ("Eclipse Adoptium", "JRE", "17.0.16", "17.0.16"),
    ("Eclipse Adoptium", "JRE", "1.8.0.462", "1.8.0.462"),
    ("Eclipse Adoptium", "JRE", "17.0.20.1", "17.0.20.1"),
    # The named install's version column appends the build; the name does not.
    ("Eclipse Adoptium", "Eclipse Temurin JDK with Hotspot 17.0.16+8 (x64)", "17.0.16.8", "17.0.16"),
    ("Eclipse Adoptium", "Eclipse Temurin JDK with Hotspot 8u332-b09 (x64)", "8.0.332.9", "1.8.0.332"),
    ("Azul Systems", "JRE", "11.0.10", "11.0.10"),
    # Zulu's own build number, not a Java SE version.
    ("Azul Systems", "JRE", "11.80.21", None),
    ("Azul Systems", "JRE", "27.30.109", None),
    # Oracle's own row is reached by NVD's name already.
    ("Oracle", "JRE", "17.0.11", None),
    # Left to Rapid7: see matching.JAVA_BUILD_VENDORS.
    ("AdoptOpenJDK", "AdoptOpenJDK JDK with Hotspot 8.0.202.08 (x64)", "8.0.202.08", None),
    ("OpenLogic", "OpenLogic-OpenJDK JDK with Hotspot 17.0.11+9 (x64)", "17.0.11.9", None),
    ("Oracle", "Java SE Development Kit 8 Update 65 (64-bit)", "8.0.650.17", None),
])
def test_a_temurin_or_azul_install_reads_as_its_java_se_version(vendor, product, version, want):
    assert java_build_version(vendor, product, version) == want


def test_oracle_only_components_do_not_speak_for_openjdk_builds():
    assert openjdk_component("Vulnerability in Oracle Java SE (component: Hotspot).")
    assert openjdk_component(None)
    for c in ("JavaFX", "Deployment", "Install", "Java Mission Control"):
        assert not openjdk_component(f"Vulnerability in Oracle Java SE (component: {c}).")


# ------------------------------------------------------------ the verdicts

def test_temurin_is_judged_against_oracles_java_se_ranges():
    below = java("srv-a", "Eclipse Adoptium", "JRE", "17.0.16")
    fixed = java("srv-b", "Eclipse Adoptium", "Eclipse Temurin JDK with Hotspot 17.0.17+10 (x64)", "17.0.17.10")
    eight = java("srv-c", "Eclipse Adoptium", "JRE", "1.8.0.452")
    index = AssetIndex([below, fixed, eight])
    assert {a.hostname for a in index.for_cve(HOTSPOT)} == {"srv-a", "srv-b", "srv-c"}
    assert _asset_verdict(below, HOTSPOT) is True
    assert _asset_verdict(eight, HOTSPOT) is True
    # Above the last affected update: exactly what an Oracle row there reads.
    oracle_fixed = java("srv-g", "Oracle", "JRE", "17.0.17")
    assert _asset_verdict(fixed, HOTSPOT) is _asset_verdict(oracle_fixed, HOTSPOT) is not True
    state, _ = resolve(HOTSPOT, index, CoverageIndex([]))
    assert state is Confidence.VULNERABLE


def test_a_line_oracle_leaves_out_is_clear_when_supported_and_unknown_when_not():
    """Oracle lists every line it supports that is affected. Java4Shell's names
    17, 21, 25 and 27: Java 11 is not affected. Java 23 is a line nobody
    fixes or assesses any more."""
    eleven = java("srv-d", "Eclipse Adoptium", "JRE", "11.0.14")
    twenty_three = java("srv-e", "Eclipse Adoptium", "JRE", "23.0.1")
    assert _asset_verdict(eleven, HOTSPOT) is False
    assert _asset_verdict(twenty_three, HOTSPOT) is None


def test_a_javafx_cve_reaches_no_temurin_install():
    javafx = CveView(**{**HOTSPOT.__dict__, "cve_id": "CVE-2026-1",
                        "description": "Vulnerability in Oracle Java SE (component: JavaFX)."})
    temurin = java("srv-a", "Eclipse Adoptium", "JRE", "17.0.16")
    assert AssetIndex([temurin]).for_cve(javafx) == []


def test_oracles_own_rows_and_a_distros_package_are_judged_as_before():
    oracle = java("srv-f", "Oracle", "JRE", "17.0.11")
    assert _asset_verdict(oracle, HOTSPOT) is True
    ubuntu = java("lx-1", "Ubuntu", "openjdk-17-jre-headless", "17.0.16+8-1~24.04.1",
                  os_release="Ubuntu Linux 24.04")
    assert java_build_version(ubuntu.vendor, ubuntu.product, ubuntu.version) is None
    assert ubuntu not in AssetIndex([ubuntu]).for_cve(HOTSPOT)


def test_a_cve_with_no_oracle_ranges_reaches_no_temurin_install():
    """Java4Shell before NVD publishes: only the distributions' package
    ranges. No guessed range - Rapid7 decides until Oracle's arrives."""
    alas = CveView(cve_id="CVE-2026-114938", vendor="Java", product="OpenJDK", fixed_versions=[],
                   cvss_score=8.1, affected_ranges=[
                       {"vendor": "Amazon", "product": "java-17-amazon-corretto", "platform": "amzn2023",
                        "end_excluding": "1:17.0.21.1+1-1.amzn2023.1"}])
    temurin = java("srv-a", "Eclipse Adoptium", "JRE", "17.0.16")
    assert AssetIndex([temurin]).for_cve(alas) == []


# ------------------------------------------------------------ the filing

@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.db'}")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as s:
        yield s


def package_item(origin, vendor, product, cve="CVE-2026-114938"):
    return RawItem(
        external_id="ALAS2-2026-4123", title=f"{product} update", summary="s", url=None,
        published_at=NOW, cve_id=cve,
        extra={"vendor": vendor, "product": product, "cves": [cve], "origin": origin,
               "advisory_id": "ALAS2-2026-4123",
               "affected_ranges": [{"vendor": vendor, "product": product, "platform": "amzn2",
                                    "end_excluding": "1:27.0.1.1+1-1.amzn2.1"}]})


@pytest.mark.parametrize("product", ["Java 27 Amazon Corretto", "openjdk-25-crac",
                                     "Java 11 Openjdk Headless", "java-17-amazon-corretto"])
def test_distribution_openjdk_packages_are_recognised(product):
    assert is_java_package(product)


def test_an_amazon_corretto_advisory_is_filed_as_java_openjdk(session):
    _upsert_cve_from_extra(session, package_item("amazon", "Amazon", "Java 27 Amazon Corretto"),
                           "vendor_advisory")
    session.flush()
    row = session.get(Cve, "CVE-2026-114938")
    assert (row.vendor, row.product) == JAVA_PACKAGE_LABEL
    assert not is_java_package("Enterprise Linux") and not is_java_package("kernel")


def test_red_hats_filing_of_an_openjdk_cve_is_kept(session):
    session.add(Cve(cve_id="CVE-2026-114938", vendor="Red Hat", product="Java 17 OpenJDK",
                    origin="redhat"))
    session.flush()
    _upsert_cve_from_extra(session, package_item("ubuntu", "Ubuntu", "openjdk-25-crac"),
                           "vendor_advisory")
    session.flush()
    assert session.get(Cve, "CVE-2026-114938").vendor == "Red Hat"


def test_stored_corretto_and_ubuntu_openjdk_filings_are_relabelled_once(session):
    session.add_all([
        Cve(cve_id="CVE-2026-114938", vendor="Amazon", product="Java 27 Amazon Corretto", origin="redhat"),
        Cve(cve_id="CVE-2026-91487", vendor="Ubuntu", product="openjdk-25-crac", origin="redhat"),
        Cve(cve_id="CVE-2026-2", vendor="Amazon", product="Kernel", origin="redhat"),
        Cve(cve_id="CVE-2026-3", vendor="Red Hat", product="Java 11 Openjdk Headless", origin="redhat"),
    ])
    session.flush()
    assert relabel_java_packages(session) == 2
    assert (session.get(Cve, "CVE-2026-91487").vendor, session.get(Cve, "CVE-2026-2").product) == ("Java", "Kernel")
    assert session.get(Cve, "CVE-2026-3").vendor == "Red Hat"
    assert relabel_java_packages(session) == 0
