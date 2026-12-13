"""The route that serves the sweep: a missing sweep must not read as zero."""
import json
from pathlib import Path
import pytest
from app.routes import software


@pytest.fixture
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(software, "VM_CACHE", tmp_path)
    return tmp_path


def write(cache, data, fetched_at="2026-10-02T09:53:40+00:00"):
    (cache / "osv_malicious.json").write_text(
        json.dumps({"fetched_at": fetched_at, "data": data}), encoding="utf-8")


def test_no_sweep_yet_is_not_a_clean_result(cache):
    out = software.malicious_packages()
    assert out["swept"] is False
    assert out["hits"] == [] and out["malicious_versions"] == 0


def test_a_corrupt_cache_reads_as_not_swept_rather_than_clean(cache):
    (cache / "osv_malicious.json").write_text("{not json", encoding="utf-8")
    assert software.malicious_packages()["swept"] is False


def test_a_clean_sweep_says_so_distinctly(cache):
    write(cache, {"hits": [], "malicious_versions": 0, "versions_checked": 20169,
                  "inventory_rows": 40000, "unevaluated": [], "unevaluated_count": 0})
    out = software.malicious_packages()
    assert out["swept"] is True
    assert out["malicious_versions"] == 0 and out["versions_checked"] == 20169


def test_unevaluated_rows_are_grouped_by_reason(cache):
    write(cache, {"hits": [], "malicious_versions": 0, "versions_checked": 5,
                  "unevaluated": [{"reason": "no OSV ecosystem for Bower"}] * 14
                                 + [{"reason": "lookup failed: HTTP 503"}] * 1000,
                  "unevaluated_count": 1014, "lookup_failures": 1000})
    out = software.malicious_packages()
    assert out["unevaluated_reasons"][0] == ("lookup failed: HTTP 503", 1000)
    assert out["unevaluated_reasons"][1] == ("no OSV ecosystem for Bower", 14)
    assert out["lookup_failures"] == 1000


def test_hits_are_passed_through(cache):
    write(cache, {"hits": [{"name": "bable-loader", "version": "0.0.1-security"}],
                  "malicious_versions": 1, "versions_checked": 5,
                  "unevaluated": [], "unevaluated_count": 0})
    out = software.malicious_packages()
    assert out["hits"][0]["name"] == "bable-loader"
    assert out["fetched_at"] == "2026-10-02T09:53:40+00:00"
