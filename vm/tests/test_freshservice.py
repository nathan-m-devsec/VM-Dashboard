"""
freshservice.py -- asset pagination and its 429 handling.
"""
import pytest

import freshservice


def _asset(name, state="In Use", eol=False):
    return {"name": name, "type_fields": {"asset_state_999": state}, "end_of_life": eol}


def test_fetch_assets_missing_creds_raises(monkeypatch):
    monkeypatch.setattr(freshservice.secrets_store, "get", lambda service, key: None)

    with pytest.raises(RuntimeError):
        freshservice.fetch_assets()


def test_fetch_assets_normal_two_page_pagination(requests_mock, fake_secrets):
    domain = fake_secrets[("freshservice", "domain")]
    page1 = {"assets": [_asset(f"ws-test-{i:03d}") for i in range(100)]}  # full page -> continue
    page2 = {"assets": [_asset("ws-test-100", state="Retired", eol=True)]}  # short page -> stop
    requests_mock.get(f"https://{domain}/api/v2/assets", [
        {"json": page1}, {"json": page2},
    ])

    rows = freshservice.fetch_assets()

    assert len(rows) == 101
    assert rows[-1] == {"hostname": "ws-test-100", "asset_state": "Retired", "end_of_life": True}
    assert requests_mock.call_count == 2


def test_fetch_assets_429_gives_up_after_bounded_retries(requests_mock, fake_secrets, monkeypatch):
    """FIXED (was REGRESSION-PIN): a persistent 429 no longer loops on one page
    forever (which could wedge a worker and, with 2 workers, the whole app).
    fetch_assets now bounds retries per page and raises a clear error. Sleeps are
    stubbed so the (now finite) loop runs instantly."""
    domain = fake_secrets[("freshservice", "domain")]
    slept = {"n": 0}
    monkeypatch.setattr(freshservice.time, "sleep", lambda s: slept.__setitem__("n", slept["n"] + 1))
    requests_mock.get(f"https://{domain}/api/v2/assets", status_code=429,
                       headers={"Retry-After": "0"})

    with pytest.raises(RuntimeError, match="rate-limiting"):
        freshservice.fetch_assets(max_retries_per_page=3)

    pages_requested = [r.qs.get("page") for r in requests_mock.request_history]
    assert pages_requested == [["1"]] * 4   # 1 initial + 3 bounded retries, then gives up -- never advanced
    assert slept["n"] == 3                   # backoff happened, but a bounded number of times
