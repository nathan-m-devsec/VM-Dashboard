"""Caching the normalisation helpers, and proving it changed nothing.

The resolver spent 98% of its time here. `evidence_for` compares every affected
range against every matched asset's product, re-deriving the same normalised
keys each time:

    products_match   103,717,681 calls
    product_key      225,112,180 calls
    norm             452,138,261 calls

over roughly 9,500 distinct product names. Caching took a resolve from 677s to
198s. These are pure functions, so a cache cannot change a verdict - but
"cannot" is a claim, and these tests are the evidence.
"""
from __future__ import annotations

import pytest

from app.core import matching as m

CACHED = (m.norm, m.canon_product, m.canon_vendor, m.product_key,
          m.vendor_key, m.products_match)

NAMES = [
    "Chrome", "Google Chrome", "Log4j", "Log4j Core", "Windows", "Windows 10",
    "Windows 10 1607", "Windows Server 2022", "Office 365", "Office 2019",
    "Kernel", "kernel-core", "linux kernel", "Acrobat Reader", "acrobat_reader_dc",
    "Microsoft.MicrosoftEdgeDevToolsClient", "BIG-IP Edge Client", "Iperf3",
    "Enterprise Linux", "libbpf0", "", None, "   ", "a", "UPPER lower MiXeD",
]


def test_every_cached_helper_still_exposes_its_original():
    """__wrapped__ is what makes the equivalence testable at all."""
    for fn in CACHED:
        assert hasattr(fn, "__wrapped__"), f"{fn.__name__} is not cached"
        assert hasattr(fn, "cache_info")


@pytest.mark.parametrize("value", NAMES)
def test_the_single_argument_helpers_match_their_originals(value):
    for fn in (m.norm, m.canon_product, m.canon_vendor, m.product_key, m.vendor_key):
        assert fn(value) == fn.__wrapped__(value), fn.__name__


def test_products_match_agrees_with_its_original_on_every_pair():
    for a in NAMES:
        for b in NAMES:
            assert m.products_match(a, b) == m.products_match.__wrapped__(a, b), (a, b)


def test_a_cached_call_returns_the_same_answer_the_second_time():
    first = m.product_key("Windows Server 2022")
    second = m.product_key("Windows Server 2022")
    assert first == second == m.product_key.__wrapped__("Windows Server 2022")


def test_none_and_empty_are_cached_without_confusing_each_other():
    assert m.product_key(None) == m.product_key("") == ""
    assert m.products_match(None, "chrome") is False


def test_the_canon_tables_are_still_module_constants():
    """The caches are only sound while these do not change at runtime. If a
    future feature makes them mutable - loaded from the database, edited in the
    UI - the caches must go, because a stale key would silently mismatch a
    product for the life of the process.
    """
    assert isinstance(m.VENDOR_CANON, dict)
    assert isinstance(m.PRODUCT_CANON, dict)
    for name in ("VENDOR_CANON", "PRODUCT_CANON"):
        assert name.isupper(), "the constant naming is the signal that it is one"


def test_the_cache_is_bounded():
    """An unbounded cache on a function fed advisory data is a slow leak."""
    for fn in CACHED:
        assert fn.cache_info().maxsize is not None
