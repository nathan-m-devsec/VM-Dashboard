"""
Pure-function parsing/classification helpers in rapid7_console.py: install-path
extraction from a finding's `proof` text, CVE extraction, product/family
keyword mapping, patch-vs-manual classification, and the validation-status
mapping. All pure functions -- no network, no cache, no fixtures needed beyond
plain values.
"""
import pytest

import rapid7_console as r7c


# ---------------------------------------------------------------------------
# _extract_path
# ---------------------------------------------------------------------------

def test_extract_path_balanced_parens_kept():
    proof = r"Installed at C:\Program Files (x86)\Vendor\tool.exe"
    assert r7c._extract_path(proof) == r"C:\Program Files (x86)\Vendor\tool.exe"


def test_extract_path_trailing_unbalanced_paren_stripped():
    proof = r"(C:\Java\jre\bin\java.dll)"
    assert r7c._extract_path(proof) == r"C:\Java\jre\bin\java.dll"


def test_extract_path_unix_path():
    proof = "Found the exploit at /opt/app/lib/vulnerable.so on the host"
    assert r7c._extract_path(proof) == "/opt/app/lib/vulnerable.so"


@pytest.mark.parametrize("proof", [
    "This host is vulnerable to the Spectre variant 2 side-channel attack.",
    "The server supports weak TLS ciphers (RC4), making it vulnerable to a MITM attack.",
])
def test_extract_path_config_protocol_prose_yields_empty(proof):
    # Config/OS/protocol vulns carry no install path -- "where possible" is
    # literal, and this is the "not possible" case.
    assert r7c._extract_path(proof) == ""


def test_extract_path_trailing_prose_trimmed():
    proof = r"Vulnerable file: C:\Program Files\App\lib.dll contains a known flaw"
    assert r7c._extract_path(proof) == r"C:\Program Files\App\lib.dll"


def test_extract_path_empty_or_none_input():
    assert r7c._extract_path("") == ""
    assert r7c._extract_path(None) == ""


# ---------------------------------------------------------------------------
# _cves
# ---------------------------------------------------------------------------

def test_cves_dedup_and_sort():
    vid = "msft-fake-CVE-2024-1234"
    title = "Also affects CVE-2024-1234 and CVE-2023-9999, see CVE-2023-9999 again"
    assert r7c._cves(vid, title) == ["CVE-2023-9999", "CVE-2024-1234"]


def test_cves_none_found_is_empty_list():
    assert r7c._cves("some-vid", "no cve identifiers in this title") == []


def test_cves_preserves_source_text_case():
    # re.I makes the SEARCH case-insensitive, but re.findall returns the
    # actual matched substring, not a normalised-case version.
    assert r7c._cves("", "affects cve-2022-0001") == ["cve-2022-0001"]


# ---------------------------------------------------------------------------
# _product
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vid,title,expected", [
    ("chrome-cpe-1", "", "Google Chrome"),
    ("some-vid", "Oracle JRE update required", "Oracle Java"),
    ("windows-msft-1", "Elevation of Privilege in Windows", "Microsoft Windows"),
    ("7zip-cpe-1", "", "7-Zip"),
])
def test_product_known_keyword_mapping(vid, title, expected):
    assert r7c._product(vid, title) == expected


def test_product_unknown_falls_back_to_capitalised_vid_segment():
    assert r7c._product("weirdproduct-1234", "Some obscure title") == "Weirdproduct"


def test_product_empty_vid_and_title_is_other():
    assert r7c._product("", "") == "Other"


# ---------------------------------------------------------------------------
# _classify -- "patch" (Windows KB the Workplace IT cycle deploys) vs "manual"
# (config change, third-party update, or no auto-patch).
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vid,fix,title,expected", [
    # KB cited, no manual-config wording -> patch
    ("msft-cve-2024-1", "Install KB5034441 from Windows Update", "", "patch"),
    # KB cited, but paired with manual wording ("registry") -> manual
    ("msft-cve-2024-2", "Apply KB5034441 or edit the registry to mitigate", "", "manual"),
    # Solution text present but no KB at all -> manual
    ("vendor-cve-2024-3", "Upgrade to the latest version of the vendor tool", "", "manual"),
    # No solution fetched; vid carries the msft- prefix -> patch
    ("msft-cve-2024-4", "", "", "patch"),
    # No solution fetched; title says Windows -> patch
    ("other-cve-2024-5", None, "Microsoft Windows Elevation of Privilege", "patch"),
    # No solution, no msft- prefix, no "windows" in title -> manual (fallback)
    ("other-cve-2024-6", "", "Some unrelated third-party title", "manual"),
])
def test_classify_patch_vs_manual(vid, fix, title, expected):
    assert r7c._classify(vid, fix, title) == expected


# ---------------------------------------------------------------------------
# _validation -- the false-positive signal from a finding's status.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("status,expected", [
    ("vulnerable", "confirmed"),
    ("vulnerable-version", "version-only"),
    ("potentially-vulnerable", "potential"),
    ("VULNERABLE", "confirmed"),  # case-insensitive
    ("something-else", ""),
    (None, ""),
])
def test_validation_mapping(status, expected):
    assert r7c._validation(status) == expected


# ---------------------------------------------------------------------------
# _vuln_meta -- exploitability plumbing
#
# The three console sweeps (aged / Patch Tuesday / fresh) build their cached vuln
# records from _vuln_meta. It always fetched the vulnerability detail object, which
# carries `exploits` and `malwareKits`, but discarded both -- so the only sort axes
# on those pages were severity, CVSS, age and device count, never "is there a
# working exploit". These pin the fields through, and pin that the pre-existing
# keys did not change shape (the docstring promises backward compatibility).
# ---------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, payload): self._p = payload
    def json(self): return self._p


def _meta(monkeypatch, payload):
    monkeypatch.setattr(r7c, "_g", lambda s, url, **kw: _FakeResp(payload))
    return r7c._vuln_meta(None, "https://console/api/3", "msft-cve-2099-0001")


def test_vuln_meta_flags_exploited_and_malware(monkeypatch):
    m = _meta(monkeypatch, {"title": "T", "severity": "Critical",
                            "cvss": {"v3": {"score": 9.8}},
                            "exploits": 3, "malwareKits": 1})
    assert m["exploited"] is True and m["malware"] is True


def test_vuln_meta_zero_counts_are_false_not_truthy(monkeypatch):
    # the API returns COUNTS; 0 must not read as "exploited"
    m = _meta(monkeypatch, {"title": "T", "exploits": 0, "malwareKits": 0})
    assert m["exploited"] is False and m["malware"] is False


def test_vuln_meta_absent_fields_default_false(monkeypatch):
    m = _meta(monkeypatch, {"title": "T"})
    assert m["exploited"] is False and m["malware"] is False


def test_vuln_meta_keeps_existing_keys(monkeypatch):
    m = _meta(monkeypatch, {"title": "T", "severity": "Severe",
                            "cvss": {"v3": {"score": 7.5}}, "published": "2099-01-01"})
    assert m["title"] == "T" and m["severity"] == "Severe"
    assert m["cvss"] == 7.5 and m["published"] == "2099-01-01"


def test_vuln_meta_failure_still_returns_the_flags(monkeypatch):
    # a failed lookup must not produce records missing the keys the sweeps read
    def boom(*a, **kw): raise RuntimeError("console down")
    monkeypatch.setattr(r7c, "_g", boom)
    m = r7c._vuln_meta(None, "https://console/api/3", "vid")
    assert m["exploited"] is False and m["malware"] is False
    assert set(m) >= {"title", "severity", "cvss", "published", "exploited", "malware"}

# ---------------------------------------------------------------------------
# _vuln_meta -- the on-disk memo
#
# Vulnerability metadata is static, so it is fetched once per id and remembered.
# That is what turns a 690-finding asset from 690 metadata GETs into ~0, and it
# is worth pinning: a regression here is invisible (the data stays correct) and
# only shows up as the console being hammered again.
# ---------------------------------------------------------------------------

def test_vuln_meta_is_fetched_once_per_vulnerability(monkeypatch):
    calls = []

    def counting(s, url, **kw):
        calls.append(url)
        return _FakeResp({"title": "T", "severity": "Critical", "cvss": {"v3": {"score": 9.8}}})

    monkeypatch.setattr(r7c, "_g", counting)
    first = r7c._vuln_meta(None, "https://console/api/3", "vid-a")
    second = r7c._vuln_meta(None, "https://console/api/3", "vid-a")

    assert len(calls) == 1, "the second lookup should come from the memo"
    assert first == second

    r7c._vuln_meta(None, "https://console/api/3", "vid-b")
    assert len(calls) == 2, "a different vulnerability is still fetched"


def test_vuln_meta_does_not_memoise_a_failed_lookup(monkeypatch):
    """A transient console error must not be remembered for 30 days: that would
    pin a placeholder title onto the vulnerability in every later sweep."""
    def boom(*a, **kw):
        raise RuntimeError("console down")

    monkeypatch.setattr(r7c, "_g", boom)
    r7c._vuln_meta(None, "https://console/api/3", "vid-flaky")
    assert "vid-flaky" not in r7c._meta_memo

    monkeypatch.setattr(r7c, "_g", lambda s, url, **kw: _FakeResp({"title": "Real title"}))
    recovered = r7c._vuln_meta(None, "https://console/api/3", "vid-flaky")
    assert recovered["title"] == "Real title"


def test_vuln_meta_save_merges_instead_of_overwriting(monkeypatch, tmp_path):
    """Several processes write this memo -- a sweep, a CLI refresh, the web app.
    Saving must not discard entries another one learned, or a full memo gets
    replaced by a partial one and every sweep pays to rebuild it."""
    import cache

    cache.save(r7c._META_KEY, {"vid-from-elsewhere": ["2099-01-01", {"title": "Theirs"}]})

    r7c._meta_memo.clear()
    r7c._meta_dirty.clear()
    monkeypatch.setattr(r7c, "_g", lambda s, url, **kw: _FakeResp({"title": "Ours"}))
    r7c._vuln_meta(None, "https://console/api/3", "vid-ours")
    r7c._meta_save()

    _, stored = cache.load(r7c._META_KEY)
    assert "vid-from-elsewhere" in stored, "another process's entry was discarded"
    assert "vid-ours" in stored, "this process's entry was not written"


# ---------------------------------------------------------------------------
# bundled checks -- the console's own CVE list
#
# 104 of ~20,000 checks cover several CVEs and name them in neither id nor
# title ("PHP Multiple Vulnerabilities Fixed in version 5.2.12" covers five), so
# the CVE search read "not in sweep" for CVEs the live lookup then found on
# hosts. _vuln_meta now keeps the `cves` field the console already returned.
# ---------------------------------------------------------------------------

def test_cves_include_the_consoles_list_for_a_bundled_check():
    listed = ["CVE-2009-4017", "CVE-2009-3557", "CVE-2009-4143"]
    assert r7c._cves("http-php-multiple-vulns-5-2-12",
                     "PHP Multiple Vulnerabilities Fixed in version 5.2.12", listed) \
        == sorted(listed)


def test_cves_union_title_and_list_and_ignore_junk():
    got = r7c._cves("vid", "fixes CVE-2024-1234", ["CVE-2023-0001", "", None, "junk", 7])
    assert got == ["CVE-2023-0001", "CVE-2024-1234"]


def test_vuln_meta_keeps_the_consoles_cve_list(monkeypatch):
    m = _meta(monkeypatch, {"title": "PHP Multiple Vulnerabilities",
                            "cves": ["cve-2009-4017", "CVE-2009-3557"]})
    assert m["cves"] == ["CVE-2009-3557", "CVE-2009-4017"]
    r7c._meta_memo.clear()
    assert _meta(monkeypatch, {"title": "T"})["cves"] == []


def test_a_memo_entry_from_before_the_cve_list_is_refetched_once(monkeypatch):
    """Otherwise a bundled check stays invisible to the CVE search for the rest
    of its 30-day TTL."""
    today = r7c.datetime.now(r7c.timezone.utc).date().isoformat()
    r7c._meta_memo["vid-old"] = [today, {"title": "T", "severity": "", "cvss": None,
                                         "published": "", "exploited": False, "malware": False,
                                         "description": ""}]
    calls = []

    def fetch(s, url, **kw):
        calls.append(url)
        return _FakeResp({"title": "T", "cves": ["CVE-2009-4017"]})

    monkeypatch.setattr(r7c, "_g", fetch)
    assert r7c._vuln_meta(None, "https://console/api/3", "vid-old")["cves"] == ["CVE-2009-4017"]
    r7c._vuln_meta(None, "https://console/api/3", "vid-old")
    assert len(calls) == 1, "refetched once, then served from the memo"


# ---------------------------------------------------------------------------
# request timeouts
#
# Three aged sweeps were lost to a flat timeout=45: twice while another job ran
# and once with the machine entirely to itself, which is what ruled out
# contention as the cause. A successful aged sweep takes 56-58s end to end, so a
# single response just over 45s is normal for the widest of the four queries.
# ---------------------------------------------------------------------------

def test_console_requests_separate_connect_from_read():
    """One number cannot serve both: off the VPN we want to fail fast, mid-query
    we want to wait. A regression to a single value would silently reintroduce
    whichever failure it did not pick."""
    import rapid7_console

    assert rapid7_console.CONNECT_TIMEOUT <= 15, "off-VPN should be reported quickly"
    assert rapid7_console.READ_TIMEOUT >= 120, "the widest sweep needs real headroom"

    seen = {}

    class _S:
        def get(self, url, **kw):
            seen.update(kw)
            raise RuntimeError("stop here -- the call shape is the point")

    try:
        rapid7_console._g(_S(), "https://console/api/3/assets")
    except RuntimeError:
        pass

    assert seen["timeout"] == (rapid7_console.CONNECT_TIMEOUT, rapid7_console.READ_TIMEOUT)


def test_an_explicit_timeout_still_wins():
    """The default must not clobber a caller that knows better."""
    import rapid7_console

    seen = {}

    class _S:
        def get(self, url, **kw):
            seen.update(kw)
            raise RuntimeError("stop")

    try:
        rapid7_console._g(_S(), "https://console/api/3/assets", timeout=(1, 2))
    except RuntimeError:
        pass

    assert seen["timeout"] == (1, 2)


# ---------------------------------------------------------------------------
# request retries
#
# The aged sweep is ~56s across 12 workers and lost a single request to a stall
# on roughly half its runs -- at 45s and again at 150s, which is what ruled out
# "merely slow". One dead call inside ThreadPoolExecutor.map fails the WHOLE
# sweep could discard previously completed requests.
# ---------------------------------------------------------------------------

def test_a_stalled_read_is_retried_rather_than_losing_the_sweep():
    import requests
    import rapid7_console

    calls = {"n": 0}

    class _S:
        def get(self, url, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise requests.exceptions.ReadTimeout("stalled")
            return "the response"

    rapid7_console.RETRY_BACKOFF_S = 0        # no real sleeping in a unit test
    assert rapid7_console._g(_S(), "https://console/api/3/assets") == "the response"
    assert calls["n"] == 2


def test_being_off_the_vpn_fails_immediately():
    """ConnectTimeout is not a stall, it is absence. Retrying it turns a ten
    second answer into a thirty second one and tells you nothing new -- and
    ConnectTimeout subclasses ConnectionError, so this is easy to get wrong."""
    import requests
    import rapid7_console

    calls = {"n": 0}

    class _S:
        def get(self, url, **kw):
            calls["n"] += 1
            raise requests.exceptions.ConnectTimeout("no route to the console")

    rapid7_console.RETRY_BACKOFF_S = 0
    with pytest.raises(requests.exceptions.ConnectTimeout):
        rapid7_console._g(_S(), "https://console/api/3/assets")
    assert calls["n"] == 1, "off-VPN should not be retried"


def test_a_permanently_stalled_read_still_gives_up():
    """Bounded, so a genuinely hung console fails the sweep rather than holding
    it open forever."""
    import requests
    import rapid7_console

    calls = {"n": 0}

    class _S:
        def get(self, url, **kw):
            calls["n"] += 1
            raise requests.exceptions.ReadTimeout("stalled")

    rapid7_console.RETRY_BACKOFF_S = 0
    with pytest.raises(requests.exceptions.ReadTimeout):
        rapid7_console._g(_S(), "https://console/api/3/assets")
    assert calls["n"] == rapid7_console.READ_RETRIES + 1
