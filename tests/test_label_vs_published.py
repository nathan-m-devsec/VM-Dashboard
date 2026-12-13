"""A name we wrote is not a name the source published.

NVD titles read "Oracle Agile Product Lifecycle Management: FasterXML
jackson-databind 2.x ...". The first half is a label this codebase builds from
the CVE's CPE record; the rest is NVD's description. Oracle is in that title
because Oracle SHIPS jackson-databind - which is true, and which the
description never says.

So the claim was real but the sentence was wrong. 530 watchlist verdicts were
ACTIONED and "routed to the owning team" on a label match, 443 of them
Microsoft, and 529 of the 530 already had a finding: the CVE pipeline was
carrying them and the supply-chain lane was raising them a second time. That
was 403 items - 11.4% - of the wall's actioned headline.

Sampling thirty of these against the LIVE NVD record settled what the fix
should be. The collector's chosen vendor agreed with the full record in 29 of
30, and 28 of the 30 CVEs listed exactly one CPE vendor. There was no arbitrary
pick and nothing was fabricated, so the answer is not to stop matching the
label - it is to say which one it was, and let the weaker evidence file rather
than interrupt somebody.
"""
from __future__ import annotations

import pytest

from app.core.lanes import GateContext, apply_gate, vendor_name_gate
from app.models import Disposition

WATCHLIST = {"Oracle": ["oracle"], "Okta": ["okta"], "Cascade Data": ["cascade data"]}
TIERS = {"Oracle": 2, "Okta": 1, "Cascade Data": 3}

# The item, in the shape it arrives from the NVD collector.
NVD_LABEL = "Oracle Agile Product Lifecycle Management"
NVD_TITLE = f"{NVD_LABEL}: FasterXML jackson-databind 2.x before 2.9.10.4 mishandles"
NVD_DESC = ("FasterXML jackson-databind 2.x before 2.9.10.4 mishandles the "
            "interaction between serialization gadgets and typing.")


def ctx(title, summary="", label=None, **kw):
    kw.setdefault("watchlist", WATCHLIST)
    kw.setdefault("watchlist_tiers", TIERS)
    kw.setdefault("severity", "critical")
    return GateContext(title=title, summary=summary, label=label, **kw)


# ------------------------------------------------------- splitting the text

def test_published_text_drops_the_label():
    c = ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL)
    assert "Oracle" in c.text
    assert "Oracle" not in c.published_text
    assert "jackson-databind" in c.published_text


def test_an_item_with_no_label_keeps_every_word():
    """Most feeds publish their own headline. Nothing is stripped from those."""
    c = ctx("Oracle confirms a breach of its support portal", "Details follow.")
    assert c.published_text.strip() == c.text.strip()


def test_only_a_label_at_the_FRONT_is_stripped():
    """The label is a prefix. A collector name appearing later in a real
    sentence is the source's own text."""
    c = ctx("Attackers abuse Oracle Agile Product Lifecycle Management",
            label="Oracle Agile Product Lifecycle Management")
    assert "Oracle" in c.published_text


def test_a_published_headline_with_a_colon_is_not_mistaken_for_a_label():
    """Why the collector DECLARES its label instead of the gate splitting on
    the first colon: real headlines are full of colons."""
    c = ctx("Breaking: Oracle confirms exploitation", "")
    assert "Oracle" in c.published_text


# ------------------------------------------- the verdict the label may reach

def test_a_label_only_match_is_filed_not_actioned():
    """The regression. Tier 2 and severe used to be enough on its own."""
    result = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    assert result.disposition == Disposition.FILED


def test_the_reason_says_it_was_the_label():
    """"The article names Oracle" and "the CPE record says Oracle" would
    otherwise read identically to whoever is triaging."""
    result = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    assert "attributes this to" in result.reason
    assert "not in the published text" in result.reason


def test_a_published_match_still_reaches_the_queue():
    """The signal the lane exists for is untouched - 2,245 of its actions rest
    on text a source published."""
    result = vendor_name_gate(ctx(
        "Oracle confirms attackers exploited a flaw in its support portal",
        "Oracle has published an emergency update."))
    assert result.disposition == Disposition.ACTIONED
    assert "routed to the owning team" in result.reason


def test_a_label_match_still_outranks_naming_nobody():
    """Filed, but not filed level with an item that names no supplier at all."""
    attributed = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    nobody = vendor_name_gate(ctx("A flaw in some library", "No supplier named."))
    assert attributed.score > nobody.score


def test_a_published_match_outranks_an_attributed_one():
    published = vendor_name_gate(ctx("Oracle confirms a support portal breach"))
    attributed = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    assert published.score > attributed.score


# --------------------------------------------------- coverage is not reduced

def test_the_supplier_is_still_matched_and_still_named():
    """The point of the change is rank, not coverage. A reader must still be
    able to see that this CVE touches Oracle."""
    result = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    assert result.matched_on == "Oracle"
    assert "Oracle" in result.reason


def test_the_lane_still_drops_nothing():
    for title, label in ((NVD_TITLE, NVD_LABEL),
                         ("Oracle confirms a breach", None),
                         ("nothing of ours at all", None)):
        assert vendor_name_gate(ctx(title, label=label)).disposition \
            != Disposition.DROPPED


def test_a_supplier_the_source_named_wins_over_one_only_attributed():
    """Sorted on evidence before tier. Tier 2 Oracle sits in the label; tier 1
    Okta is in the description - and Okta is the one a reader should see."""
    result = vendor_name_gate(ctx(
        NVD_TITLE, "The maintainers credit Okta for the report.", label=NVD_LABEL))
    assert result.matched_on == "Okta"
    assert result.disposition == Disposition.ACTIONED


def test_a_lower_tier_published_name_still_beats_an_attributed_higher_tier():
    """Evidence first, then tier - a tier 3 supplier somebody actually wrote
    about is a better sentence than a tier 2 the CPE record implies."""
    result = vendor_name_gate(ctx(
        NVD_TITLE, "Cascade Data has published its own advisory.", label=NVD_LABEL))
    assert result.matched_on == "Cascade Data"


# --------------------------------------------------------- through the lane

def test_the_gate_is_reached_the_same_way_through_apply_gate():
    result = apply_gate("watchlist", ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL))
    assert result.disposition == Disposition.FILED
    assert "not in the published text" in result.reason


@pytest.mark.parametrize("severity", ["critical", "important", None])
def test_severity_cannot_promote_a_label_match_on_its_own(severity):
    result = vendor_name_gate(ctx(NVD_TITLE, NVD_DESC, label=NVD_LABEL,
                                  severity=severity))
    assert result.disposition == Disposition.FILED
