"""One machine's name, however a tool spells it.

Rapid7, NinjaOne and the inventory name the same laptop "ACMEUK-LAP-DEMO-258",
"acmeuk-lap-demo-258.acme.test" and, where the console holds it on two addresses,
"ACMEUK-LAP-DEMO-258 (198.51.100.100)" (inventory._disambiguate_hostnames). Every
cross-tool join on the board is on this key.

Splitting on the first dot alone would collapse distinct IP addresses into the
same key and leave part of an address attached to a disambiguated hostname.
Strip the address suffix before comparing names and preserve standalone IPs.
"""
from __future__ import annotations

import re

# The inventory's own suffix, " (address)", added only to split a name.
_SPLIT_SUFFIX = re.compile(r"\s*\([^)]*\)\s*$")
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
# A port after a name or IPv4 address ("acmeuk-lap-demo-258.acme.test:3389"); an
# IPv6 address has colons of its own and carries a port only in brackets.
_PORT = re.compile(r":\d{1,5}$")


def short_host(name) -> str:
    """Lowercase, without the DNS suffix, the inventory's address suffix or a
    port. An IP address is kept whole: it has no domain to drop. Brackets
    ("[fe80::1]:443", "[acmeuk-lap-demo-258]") are a URL's, not the name's (otherwise
    an IPv6 address reads as its first group)."""
    text = _SPLIT_SUFFIX.sub("", str(name or "").strip()).lower()
    if text.startswith("[") and "]" in text:
        return short_host(text[1:text.index("]")])
    if text.count(":") > 1:
        return text                                   # IPv6
    text = _PORT.sub("", text)
    return text if _IPV4.fullmatch(text) else text.split(".")[0]
