"""An alias that is an ordinary word matches ordinary prose.

Word boundaries were already in place and were never the problem: "monday" is
anchored perfectly and still fires on every article reporting that something
happened on Monday. The watchlist carries monday.com under its real name, so
"Adobe Patches Magento Zero-Day Exploited to Deploy Rust Backdoor and PHP Web
Shell" was recorded as naming a sub-processor and badged Acme-relevant on the
strength of the word "Monday" in its body.

It surfaced when the intel page gained an Acme-only filter. A false relevance
match is bad ordering anywhere; in a filter built to narrow the page to what is
ours, it is the one row that survives.

Measured before changing anything: across every item collected, "monday"
appeared once - as a weekday - and "monday.com" never. The bare word carries no
information here. The qualified form does.
"""
from __future__ import annotations

import pytest

from app.core.matching import QUALIFIED_ALIASES, alias_hits

WATCHLIST = ["Monday", "monday", "monday.com"]


# --------------------------------------------------------- the weekday case

@pytest.mark.parametrize("text", [
    "Adobe patches a Magento zero-day exploited to deploy a Rust backdoor. "
    "Adobe on Monday released an out-of-band update.",
    "Microsoft confirmed the flaw Monday afternoon.",
    "Monday, 8 September 2026: CISA adds two flaws to KEV.",
    "The patch is expected by Monday's maintenance window.",
])
def test_the_weekday_no_longer_names_a_sub_processor(text):
    assert alias_hits(text, WATCHLIST) is None


def test_the_item_that_found_this():
    """The exact headline, in the shape it appeared on the intel page."""
    text = ("Adobe Patches Magento Zero-Day Exploited to Deploy Rust Backdoor "
            "and PHP Web Shell. Adobe on Monday released security updates.")
    assert alias_hits(text, WATCHLIST) is None


# ------------------------------------------------ the vendor is still caught

@pytest.mark.parametrize("text,expected", [
    ("monday.com discloses a data exposure affecting customer boards", "monday.com"),
    ("Attackers abused a Monday.com webhook to reach internal channels", "monday.com"),
    ("Work management platform monday.com has patched the flaw.", "monday.com"),
])
def test_the_qualified_form_still_matches(text, expected):
    assert alias_hits(text, WATCHLIST) == expected


def test_the_returned_hit_is_the_form_the_article_actually_used():
    """The reason string says "matched on '...'". Naming a form the article
    never contained would be evidence a reader cannot check."""
    assert alias_hits("a monday.com outage", WATCHLIST) == "monday.com"


def test_a_qualified_alias_is_not_matched_by_a_longer_word():
    assert alias_hits("mondays are busy", WATCHLIST) is None
    assert alias_hits("monday.combine is not a product", WATCHLIST) is None


# ------------------------------------------------------------- the mechanism

def test_every_qualified_alias_is_lowercase_and_matchable():
    """Lookup is by lowercased alias; a capitalised key would never be found.
    A form shorter than three characters is skipped by the length guard above
    it and would silently never fire."""
    for alias, forms in QUALIFIED_ALIASES.items():
        assert alias == alias.lower() and alias.strip() == alias
        for form in forms:
            assert form == form.lower() and len(form) >= 3


def test_an_ordinary_alias_is_untouched():
    """The guard applies to the listed aliases and nothing else."""
    assert alias_hits("Okta confirms a support-system breach", ["Okta"]) == "Okta"
    assert alias_hits("CrowdStrike Falcon sensor update", ["CrowdStrike"]) \
        == "CrowdStrike"


def test_word_boundaries_still_hold_for_everything_else():
    """The original guard, pinned: substring matching would put AWS on the
    board for the word "laws"."""
    assert alias_hits("new laws on data retention", ["AWS"]) is None
    assert alias_hits("an AWS outage in eu-west-2", ["AWS"]) == "AWS"


def test_an_empty_form_list_disables_an_alias_entirely(monkeypatch):
    """The documented way to retire an ordinary word that has no qualified
    form worth keeping."""
    monkeypatch.setitem(QUALIFIED_ALIASES, "cascade", ())
    assert alias_hits("a cascading failure across the cascade", ["Cascade"]) is None


# ---------------------------------------------- the rest of the ordinary words
#
# Every string below is lifted from an item this board actually collected. The
# aliases were chosen by reading what they matched, not by guessing which ones
# looked risky - which is why `ftd` and `kics` are not on the list despite
# matching 228 times and looking like acronyms.

SEQ = ["SEQ", "seq", "structured logs", "datalust"]
ECLIPSE = ["Eclipse STS", "eclipse sts", "spring tool suite", "eclipse"]
CROWDSTRIKE = ["CrowdStrike", "crowdstrike", "falcon"]
CASCADE = ["Cascade", "cascade"]
ATLAS = ["Atlas", "atlas"]
LUCID = ["Lucidchart", "lucid chart", "lucidchart", "lucid"]


@pytest.mark.parametrize("text", [
    "prompt_to_seq() wraps a scalar string or a single token-id list",
    "new->id = (new->seq << ipcmni_seq_shift()) + idx",
    "it safe to access the sk by asoc->base.sk in sctp_assocs_seq_show()",
    "release mutex after nft_gc_seq_end from abort path",
    "checking the entries against movements coming from resync_handle_seq_match()",
])
def test_kernel_source_is_not_a_log_server(text):
    """An underscore is a word boundary, so C identifiers read as prose. This
    routed five Linux kernel CVEs to a team as "your tier 2 supplier is named
    in a severe item" - the worst outcome available, because SEQ is tier 2 and
    that combination actions rather than files."""
    assert alias_hits(text, SEQ) is None


def test_the_log_server_is_still_reachable_by_its_vendor():
    assert alias_hits("Datalust patches an auth bypass in its log server", SEQ) \
        == "datalust"


@pytest.mark.parametrize("text", [
    "The eclipse leak site posted 1 unverified extortion claim",
    "The security researcher known as Chaotic Eclipse (aka INFINITE NIGHTMARE, "
    "MSNightmare, and Nightmare-Eclipse) has dropped a zero-day",
    'An anonymous researcher who uses the "Nightmare Eclipse" handle released '
    "a CrowdStrike Falcon zero-day",
])
def test_a_leak_site_and_a_researcher_handle_are_not_an_ide(text):
    assert alias_hits(text, ["Eclipse STS", "eclipse"]) is None


def test_the_ide_is_still_caught_by_the_names_it_is_actually_called():
    assert alias_hits("Eclipse STS 4.21 ships a patched JDT", ECLIPSE) == "Eclipse STS"
    assert alias_hits("A flaw in Spring Tool Suite", ECLIPSE) == "spring tool suite"
    assert alias_hits("The Eclipse Foundation has released a fix", ECLIPSE) \
        == "eclipse foundation"


@pytest.mark.parametrize("text", [
    "The falcon leak site posted 1 unverified extortion claim against orgs",
    "ib_umad rdma_cm ib_cm iw_cm falcon_lsm_serviceable(PE) falcon_nf_netcontain(PE)",
])
def test_a_leak_site_and_a_kernel_taint_list_are_not_an_edr_product(text):
    assert alias_hits(text, ["CrowdStrike Falcon", "falcon"]) is None


def test_the_edr_product_is_still_caught_when_it_is_named_in_full():
    """Both real matches in the corpus wrote it out. Neither needed the bare
    word, because the vendor's own name is already an alias."""
    text = ("Researcher Releases FalconFlank PoC Showing Privilege Escalation "
            "in CrowdStrike Falcon")
    assert alias_hits(text, CROWDSTRIKE) == "CrowdStrike"
    assert alias_hits(text, ["falcon"]) == "crowdstrike falcon"


@pytest.mark.parametrize("text", [
    "Outages at one organization may cascade across interconnected systems",
    "it calls device_unregister() on the child port, which can cascade",
])
def test_the_english_verb_is_not_a_planning_tool(text):
    assert alias_hits(text, CASCADE) is None


def test_a_mongodb_atlas_advisory_is_not_a_services_partner():
    """MongoDB Atlas advisories are common, so the collision recurs by design."""
    text = ("Improper authorization in MongoDB Atlas allows an "
            "authorized attacker to elevate privileges")
    assert alias_hits(text, ATLAS) is None


def test_the_diagramming_tool_loses_nothing_by_giving_up_the_adjective():
    assert alias_hits("a lucid explanation of the exploit chain", LUCID) is None
    assert alias_hits("Lucidchart discloses a token leak", LUCID) == "Lucidchart"
    assert alias_hits("a flaw in lucid chart export", LUCID) == "lucid chart"


# ------------------------------------------------ the ones that stay as they are

def test_a_frequent_acronym_is_not_the_same_as_a_false_one():
    """`ftd` matched 228 times and looked exactly like the others. Every one
    was a real Cisco Firepower Threat Defense advisory, so frequency was never
    the test - what the word turned out to mean was."""
    text = ("Cisco Secure Firewall Adaptive Security Appliance (ASA) and Secure "
            "Firewall Threat Defense (FTD) Software contain a vulnerability")
    assert alias_hits(text, ["Cisco Firepower", "firepower", "ftd"]) == "ftd"


def test_the_scanner_acronym_was_a_true_match_all_along():
    text = ("abuse of the open-source security scanners Trivy and Checkmarx "
            "KICS and the AI gateway LiteLLM")
    assert alias_hits(text, ["Checkmarx", "kics"]) == "Checkmarx"
    assert alias_hits(text, ["kics"]) == "kics"


# ------------------------------------------- the coverage this costs, in writing

def test_every_banned_supplier_is_declared():
    """A banned alias quietly un-watches a supplier, and on a board built round
    not missing things that is the more expensive failure. Any vendor whose
    every alias is banned must be named in the constant, so the hole is
    reviewed rather than discovered."""
    import csv
    import io as _io

    from app.core.matching import UNMATCHABLE_PENDING_A_REAL_ALIAS

    stranded = set()
    with _io.open("seed/watchlist.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            names = [row["name"]] + [a.strip() for a in row["aliases"].split(",")
                                     if a.strip()]
            # An alias is live when alias_hits could return it: long enough
            # to survive the length guard, and either unlisted or holding at
            # least one qualified form.
            live = [n for n in names if len(n.strip()) >= 3
                    and QUALIFIED_ALIASES.get(n.strip().lower(), ("x",))]
            if not live:
                stranded.add(row["name"])

    assert stranded <= set(UNMATCHABLE_PENDING_A_REAL_ALIAS), (
        f"unreviewed: {stranded - set(UNMATCHABLE_PENDING_A_REAL_ALIAS)}")


def test_a_stranded_supplier_really_cannot_be_matched():
    """The constant is not decorative - these two genuinely match nothing."""
    for aliases, name in ((CASCADE, "Cascade"), (ATLAS, "Atlas")):
        assert alias_hits(f"{name} confirms a breach of its systems", aliases) is None
