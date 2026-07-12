import pytest
import cache


@pytest.fixture
def tmp_cache(tmp_path, monkeypatch):
    """Redirect cache.py's on-disk store to a throwaway directory, so tests never
    touch the real cache/ (the seeded demo data or, in production, live asset data)."""
    monkeypatch.setattr(cache, "CACHE_DIR", str(tmp_path / "cache"))
    return cache
