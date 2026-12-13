"""Feed links: an item's link becomes the
href of its title on the board, so only http(s) links are kept."""
from __future__ import annotations

import pytest


@pytest.mark.parametrize("url, kept", [
    ("https://www.bleepingcomputer.com/news/x", True),
    ("http://feeds.example/item", True),
    ("  HTTPS://Example.com/a ", True),
    ("javascript:alert(1)", False),
    ("JavaScript:alert(1)", False),
    ("data:text/html,<script>", False),
    ("//evil.example/x", False),
    ("", False),
    (None, False),
])
def test_only_web_links_are_kept_from_a_feed(url, kept):
    from app.jobs.collect import _web_link

    assert (_web_link(url) is not None) is kept
