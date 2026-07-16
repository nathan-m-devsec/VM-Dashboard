import datetime

import rapid7_console as r7c


# --------------------------------------------------------------- _cves ----

def test_cves_extracts_and_sorts_multiple_ids():
    assert r7c._cves("x", "Affects CVE-2024-9999 and CVE-2024-1111") == [
        "CVE-2024-1111", "CVE-2024-9999",
    ]


def test_cves_dedupes_the_same_id_seen_twice():
    assert r7c._cves("CVE-2024-1709", "Windows EoP (CVE-2024-1709)") == ["CVE-2024-1709"]


def test_cves_returns_empty_list_when_none_found():
    assert r7c._cves("msft-generic-01", "No CVE referenced here") == []


# ------------------------------------------------------------ _product ----

def test_product_matches_a_known_keyword():
    assert r7c._product("x", "Google Chrome Enterprise update") == "Google Chrome"


def test_product_prefers_the_more_specific_keyword_first():
    # "openjdk" must win over the more generic "jdk"/"java" entries later in the list.
    assert r7c._product("x", "Vulnerability in OpenJDK runtime") == "OpenJDK"


def test_product_falls_back_to_the_id_prefix_when_nothing_matches():
    assert r7c._product("acme-99999", "Some unlisted internal finding") == "Acme"


def test_product_falls_back_to_other_when_id_is_empty():
    assert r7c._product("", "") == "Other"


# --------------------------------------------------------- _validation ----

def test_validation_maps_known_status_case_insensitively():
    assert r7c._validation("Vulnerable") == "confirmed"
    assert r7c._validation("vulnerable-version") == "version-only"


def test_validation_is_blank_for_unknown_or_missing_status():
    assert r7c._validation("something-else") == ""
    assert r7c._validation(None) == ""


# ----------------------------------------------------------- _age_days ----

def test_age_days_none_without_a_since_value():
    assert r7c._age_days(None) is None


def test_age_days_none_for_an_unparseable_value():
    assert r7c._age_days("not-a-date") is None


def test_age_days_computes_elapsed_days():
    ten_days_ago = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)
    ).isoformat()
    assert r7c._age_days(ten_days_ago) == 10


# ------------------------------------------------------------ _classify ----

def test_classify_patch_when_fix_names_a_kb_with_no_manual_steps():
    assert r7c._classify("msft-cve-2024-1709", "Install KB5034441 to remediate.", "Windows EoP") == "patch"


def test_classify_manual_when_fix_names_a_kb_but_also_needs_manual_steps():
    fix = "Apply KB5034441, or edit the registry to disable the affected feature."
    assert r7c._classify("msft-cve-2024-1709", fix, "Windows EoP") == "manual"


def test_classify_manual_when_a_fix_exists_but_isnt_a_kb():
    assert r7c._classify("chrome-123", "Upgrade Chrome to the latest version.", "Chrome vuln") == "manual"


def test_classify_patch_fallback_for_msft_prefixed_id_with_no_fix_fetched():
    assert r7c._classify("msft-something", "", "some title") == "patch"


def test_classify_patch_fallback_when_title_mentions_windows():
    assert r7c._classify("other-id", "", "Windows Elevation of Privilege") == "patch"


def test_classify_manual_fallback_otherwise():
    assert r7c._classify("chrome-123", "", "Chrome vulnerability") == "manual"


# --------------------------------------------------------- _extract_path ----

def test_extract_path_finds_a_windows_path_and_trims_trailing_prose():
    proof = r"The file C:\Program Files\Java\jre\bin\java.dll is vulnerable"
    assert r7c._extract_path(proof) == r"C:\Program Files\Java\jre\bin\java.dll"


def test_extract_path_keeps_balanced_parens_but_strips_a_stray_trailing_one():
    proof = r"Found (C:\Program Files (x86)\Java\java.dll)"
    assert r7c._extract_path(proof) == r"C:\Program Files (x86)\Java\java.dll"


def test_extract_path_finds_a_linux_path():
    proof = "The binary /opt/app/lib/libssl.so is the vulnerable component"
    assert r7c._extract_path(proof) == "/opt/app/lib/libssl.so"


def test_extract_path_returns_empty_for_a_config_only_finding():
    assert r7c._extract_path("TLS 1.0 is enabled on this service") == ""


def test_extract_path_returns_empty_for_blank_proof():
    assert r7c._extract_path("") == ""
    assert r7c._extract_path(None) == ""


# ------------------------------------------------------- Patch Tuesday date math ----

def test_patch_tuesday_is_the_second_tuesday_of_the_month():
    # Same well-known reference dates trends.py's independent copy is tested against.
    assert r7c._patch_tuesday(2023, 10) == datetime.date(2023, 10, 10)
    assert r7c._patch_tuesday(2024, 1) == datetime.date(2024, 1, 9)


def test_pt_cycles_returns_n_strictly_descending_dates_not_in_the_future():
    today = datetime.datetime.now(datetime.timezone.utc).date()
    cycles = r7c._pt_cycles(4)
    assert len(cycles) == 4
    assert all(d <= today for d in cycles)
    assert cycles == sorted(cycles, reverse=True)
    assert len(set(cycles)) == 4
