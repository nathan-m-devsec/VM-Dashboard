"""Collection lanes and their gates - section 6.

One gate for everything is what lost the breach story. Each lane gets its own
gate, and NOTHING IS EVER DELETED - only dispositioned. Every DROPPED row
carries a human-readable reason and is reinstatable from the Intake view.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from app.core.declared_estate import short_name
from app.core.matching import alias_earliest, alias_hits
from app.models import Disposition

# ---------------------------------------------------------------- gate context


@dataclass
class GateContext:
    """Everything a gate is allowed to look at. No database access inside a gate."""

    title: str
    summary: str
    cve_id: str | None = None
    # vendor/product pairs the estate actually runs
    estate_vendors: set[str] | None = None
    # watchlist: canonical name -> aliases, and canonical name -> tier
    watchlist: dict[str, list[str]] | None = None
    watchlist_tiers: dict[str, int] | None = None
    # CVE ids that are on KEV, and CVE ids whose EPSS crossed the threshold today
    kev_ids: set[str] | None = None
    # The subset of kev_ids that CISA lists. kev_ids also holds VulnCheck's
    # wider catalogue, which counts as exploited for gating but is a different
    # claim and must be SAID differently. None = every KEV id is CISA's (the
    # behaviour before VulnCheck was switched on, and what older callers mean).
    cisa_kev_ids: set[str] | None = None
    epss_crossings: set[str] | None = None
    asset_match_count: int = 0
    severity: str | None = None
    cvss_score: float | None = None
    # The prefix a collector prepended to the title, when it did. See
    # `published_text` below for why a gate needs to know.
    label: str | None = None
    # Packages in OUR dependency inventory whose name matches this item's label.
    # Computed by the caller, like every other field on this context, because a
    # gate may not reach a database or a cache. Empty on every lane except
    # malicious_package.
    packages_pulled: tuple[str, ...] = ()
    # A product Acme has DECLARED it runs but the inventory cannot see (network
    # kit without an agent) that this item names, as a readable label; set by
    # the caller from config/declared_estate.json. The vendor-advisory gate
    # files on it; news relevance and the situational lane count it as a name
    # the estate runs. See app/core/declared_estate.py.
    declared: str | None = None
    # Set when asset_match_count came from a product named only in the
    # advisory's TEXT (a GitHub advisory that lists no package: "sshd in
    # OpenSSH before 10.6p2 ..."). A looser match than a
    # structured one, so it files rather than actions unless the CVE is on KEV.
    named_product: str | None = None

    @property
    def text(self) -> str:
        return f"{self.title}\n{self.summary or ''}"

    @property
    def published_text(self) -> str:
        """`text` with the label this codebase wrote stripped off the front.

        NVD titles read "Oracle Agile Product Lifecycle Management: FasterXML
        jackson-databind 2.x ..." - Oracle is in that title because Oracle
        ships the library, which the CPE record says and the description does
        not. The fact is NVD's and it is true; the sentence is ours.

        That difference decides RANK, never coverage. A supplier named only in
        the label is still matched, still recorded and still filed - it is
        simply not the same evidence as a source publishing their name. 530
        severe CVEs had been actioned on it and routed to owning teams, 443 of
        them ordinary Microsoft patch days that the CVE pipeline already
        carried: 529 of the 530 already had a finding.
        """
        title = self.title or ""
        if self.label and title.startswith(self.label):
            title = title[len(self.label):].lstrip(": -")
        return f"{title}\n{self.summary or ''}"

    @property
    def on_kev(self) -> bool:
        return bool(self.cve_id and self.kev_ids and self.cve_id in self.kev_ids)

    @property
    def on_cisa_kev(self) -> bool:
        return self.on_kev and (self.cisa_kev_ids is None or self.cve_id in self.cisa_kev_ids)

    @property
    def kev_label(self) -> str:
        """Which catalogue says it is exploited, for reason strings.

        Switching VulnCheck on put ~3,700 CVEs into kev_ids that
        CISA does not list, and every reason here read "on CISA KEV" for them
        -- Text4Shell on 199 hosts among them. An analyst pushing back on a
        ticket deserves to know which claim they are looking at."""
        return "CISA KEV" if self.on_cisa_kev else "VulnCheck KEV (not on CISA's list)"

    @property
    def is_severe(self) -> bool:
        """Notable. Used by lanes that never drop, to rank rather than to gate."""
        if self.on_kev:
            return True
        if (self.severity or "").strip().lower() in {"critical", "important", "high"}:
            return True
        return self.cvss_score is not None and self.cvss_score >= 8.0

    @property
    def is_urgent(self) -> bool:
        """Needs a human TODAY.

        Deliberately narrower than is_severe. Red Hat alone publishes ~200
        advisories a week and rates most of them Important; actioning all of
        them produces a queue nobody reads, which is its own kind of blindness.
        Known exploitation, or a critical rating, is the bar.
        """
        if self.on_kev:
            return True
        if (self.severity or "").strip().lower() == "critical":
            return True
        return self.cvss_score is not None and self.cvss_score >= 9.0


@dataclass
class GateResult:
    disposition: Disposition
    reason: str
    score: float = 0.0
    matched_on: str | None = None


Gate = Callable[[GateContext], GateResult]


# ---------------------------------------------------------------- relevance scoring

# Words that make a general-news item worth a look even with no CVE and no asset.
SITUATIONAL_TERMS = [
    "breach", "data breach", "ransomware", "extortion", "supply chain",
    "compromise", "compromised", "exploited in the wild", "zero-day", "zero day",
    "incident", "leaked", "credential", "cisa", "advisory", "nation-state",
]
SECTOR_TERMS = [
    "saas", "cloud", "uk", "united kingdom", "ireland", "europe", "gdpr",
    "software vendor", "identity provider", "sso", "ci/cd", "pipeline",
]
RELEVANCE_THRESHOLD = 0.35


# Estate names too short or too common to match prose. "Edge", "Git", "file",
# "grep" and "bash" are all real products on real hosts here, and all of them
# appear in ordinary sentences. A name has to be distinctive to be evidence.
ESTATE_NAME_MIN = 5
ESTATE_STOP_NAMES = {
    "linux", "unknown", "python", "java", "docker", "node", "google",
    "microsoft", "apache", "oracle", "mozilla", "adobe", "apple",
}


def estate_names(vendors) -> list[str]:
    """The estate names worth matching an article against.

    Headlines typically use vendor names. The stop list drops the
    ones that would match half the security press on their own - an article
    saying "Microsoft" tells us nothing, because everything here is Microsoft.
    """
    out = []
    for name in sorted(vendors or ()):
        clean = (name or "").strip()
        if len(clean) < ESTATE_NAME_MIN:
            continue
        if clean.lower() in ESTATE_STOP_NAMES:
            continue
        # "CrowdStrike, Inc." and "Zoho Corporation Pvt. Ltd." match on the
        # first word; the suffix is corporate noise a headline never carries.
        out.append(clean.split(",")[0].strip())
    return out


def estate_hit(text: str, vendors) -> str | None:
    """The estate vendor this text names first (title before summary), or None.

    Earliest in the text, not first in the alphabet: an article about a Linux
    kernel flaw "affecting Ubuntu, Red Hat" that mentions Anthropic two
    sentences later is about Red Hat's estate, not Anthropic's.
    """
    names = estate_names(vendors)
    return alias_earliest(text, names) if names else None


def relevance_score(ctx: GateContext) -> tuple[float, list[str]]:
    """Cheap, explainable keyword scoring. Every point is traceable to a term."""
    text = ctx.text.lower()
    score = 0.0
    hits: list[str] = []

    if ctx.cve_id:
        score += 0.25
        hits.append(f"carries {ctx.cve_id}")
    if ctx.asset_match_count:
        score += 0.35
        hits.append(f"{ctx.asset_match_count} asset match(es)")

    for term in HIGH_SIGNAL:
        if term in text:
            score += 0.30
            hits.append(term)
            break
    for term in SITUATIONAL_TERMS:
        if term in text:
            score += 0.15
            hits.append(term)
            break
    for term in SECTOR_TERMS:
        if term in text:
            score += 0.10
            hits.append(term)
            break

    if ctx.watchlist:
        for name, aliases in ctx.watchlist.items():
            if alias_hits(text, [name, *aliases]):
                score += 0.30
                hits.append(f"names {name}")
                break

    # Does the article name something this estate actually runs?
    #
    # This is what makes an item relevant to US rather than merely interesting.
    # `asset_match_count` above only fires when a COLLECTOR supplied a vendor
    # and product. News feeds can omit that metadata even when the headline
    # names an inventoried product.
    #
    # `estate_vendors` was already being collected on every run and passed into
    # this context. Nothing read it.
    #
    # Declared kit counts too (config/declared_estate.json): "WordPress RCE
    # Flaw Draws Nearly 63,000 Attack Attempts" named WordPress core, which Acme
    # runs with no Rapid7 agent to say so, and was dropped.
    named = estate_hit(text, ctx.estate_vendors) or short_name(ctx.declared)
    if named:
        score += 0.30
        hits.append(f"estate runs {named}")

    return round(min(score, 1.0), 2), hits


# ---------------------------------------------------------------- the gates


def asset_match_gate(ctx: GateContext) -> GateResult:
    """vendor_advisory: an advisory only reaches the board if we run the thing.

    A product-family match alone is not enough to demand someone's attention
    today - most vendor advisories are routine. Matching AND severe is what
    actions an item; matching alone files it, still fully visible.
    """
    if ctx.asset_match_count > 0 and ctx.named_product and not ctx.on_kev:
        return GateResult(
            Disposition.FILED,
            f"Names {ctx.named_product}, which {ctx.asset_match_count} host(s) in the inventory "
            "run (read from the advisory's text: it lists no package) - filed and visible; "
            "check the advisory's conditions",
            score=0.5,
        )
    if ctx.asset_match_count > 0:
        if ctx.is_urgent:
            why = f"on {ctx.kev_label}" if ctx.on_kev else f"severity {ctx.severity or ctx.cvss_score}"
            return GateResult(
                Disposition.ACTIONED,
                f"Matches {ctx.asset_match_count} host(s) in the inventory and is {why}",
                score=0.9,
            )
        return GateResult(
            Disposition.FILED,
            f"Matches {ctx.asset_match_count} host(s) but is not severe enough to action "
            "today - filed and still visible",
            score=0.5,
        )
    if ctx.declared:
        # No host count: nobody has one. The SOC declared it runs this kit and
        # the inventory cannot see it -- which is the whole reason for the list.
        if ctx.is_urgent:
            why = f"on {ctx.kev_label}" if ctx.on_kev else f"severity {ctx.severity or ctx.cvss_score}"
            return GateResult(
                Disposition.ACTIONED,
                f"Names {ctx.declared}, which Acme has declared it runs (the Rapid7 inventory "
                f"cannot see it), and is {why}",
                score=0.85,
            )
        return GateResult(
            Disposition.FILED,
            f"Names {ctx.declared}, which Acme has declared it runs (the Rapid7 inventory "
            "cannot see it) - filed and visible",
            score=0.5,
        )
    if ctx.on_kev:
        return GateResult(
            Disposition.FILED,
            ("No asset match, but the CVE is on the CISA KEV catalogue - kept visible"
             if ctx.on_cisa_kev else
             "No asset match, but VulnCheck lists the CVE as exploited (not on CISA's "
             "catalogue) - kept visible"),
            score=0.6,
        )
    return GateResult(
        Disposition.DROPPED,
        "Dropped by: vendor advisory lane - no host in the inventory runs this product",
        score=0.1,
    )


def vendor_name_gate(ctx: GateContext) -> GateResult:
    """watchlist: may_drop=False. A sub-processor named in a feed always stays.

    Being named is never a reason to drop, but it is not automatically a reason
    to interrupt someone either - "Microsoft" appears in half the security news
    published on any given day. A tier 1 or 2 supplier named in something
    severe is actioned; everything else is filed and stays readable.
    """
    watchlist = ctx.watchlist or {}
    tiers = ctx.watchlist_tiers or {}
    published = ctx.published_text

    # (name, hit, tier, was the name in text the SOURCE published)
    matches: list[tuple[str, str, int, bool]] = []
    for name, aliases in watchlist.items():
        hit = alias_hits(ctx.text, [name, *aliases])
        if hit:
            matches.append((name, hit, tiers.get(name, 3),
                            alias_hits(published, [name, *aliases]) is not None))

    if not matches:
        return GateResult(
            Disposition.FILED,
            "No sub-processor named. Filed - this lane never drops",
            score=0.2,
        )

    # A supplier the source actually named outranks one only our own label
    # mentions, whatever their tiers. Sorting the other way round would let a
    # CPE attribution decide the sentence a reader sees.
    matches.sort(key=lambda m: (not m[3], m[2]))
    name, hit, tier, in_published = matches[0]
    others = f" (+{len(matches) - 1} more)" if len(matches) > 1 else ""

    if tier <= 2 and ctx.is_severe and in_published:
        return GateResult(
            Disposition.ACTIONED,
            f"Names tier {tier} sub-processor {name} (matched on '{hit}'){others} "
            "in a severe item - routed to the owning team",
            score=0.85,
            matched_on=hit,
        )

    if not in_published:
        # True, and a weaker claim. The CVE record attributes the software to
        # them; nobody published their name. Filed with the distinction in
        # writing, because "the article names Oracle" and "the CPE record says
        # Oracle" would otherwise read identically to whoever is triaging.
        return GateResult(
            Disposition.FILED,
            f"The CVE record attributes this to tier {tier} sub-processor {name} "
            f"(matched on '{hit}' in the label, not in the published text)"
            f"{others}. Filed - this lane never drops",
            score=0.35 if tier <= 2 else 0.25,
            matched_on=hit,
        )

    return GateResult(
        Disposition.FILED,
        f"Names tier {tier} sub-processor {name} (matched on '{hit}'){others}. "
        "Filed - this lane never drops",
        score=0.45 if tier <= 2 else 0.3,
        matched_on=hit,
    )


def threshold_gate(ctx: GateContext) -> GateResult:
    """kev_epss: may_drop=False. A KEV addition or an EPSS crossing is never dropped."""
    cid = ctx.cve_id
    if cid and ctx.kev_ids and cid in ctx.kev_ids:
        return GateResult(
            Disposition.ACTIONED,
            (f"{cid} is on the CISA KEV catalogue - known exploited" if ctx.on_cisa_kev
             else f"{cid} is on VulnCheck's KEV list - exploited per VulnCheck, not on "
                  "CISA's catalogue"),
            score=1.0,
        )
    if cid and ctx.epss_crossings and cid in ctx.epss_crossings:
        return GateResult(
            Disposition.ACTIONED,
            f"{cid} crossed the EPSS threshold since the last run",
            score=0.8,
        )
    return GateResult(
        Disposition.FILED,
        "Below threshold today. Filed - this lane never drops, scores can move overnight",
        score=0.3,
    )


AI_TERMS = [
    "prompt injection", "llm", "large language model", "mcp", "model context protocol",
    "ai agent", "agentic", "copilot", "slopsquatting", "hallucinat", "openai",
    "anthropic", "langchain", "langflow", "litellm", "n8n", "rag ", "jailbreak",
    "ai model", "machine learning", "genai", "generative ai",
]


def malicious_package_gate(ctx: GateContext) -> GateResult:
    """malicious_package: may_drop=True, and the drop rule is the whole design.

    This feed publishes ~33 known-malicious packages a day. Almost none of them
    will ever be in our dependency tree, and a lane that kept them all would add
    12,000 critical-severity items a year to a board whose job is to be read.

    So the test is not "is this bad" -- every item here is bad by definition --
    it is "do WE pull it". That is the only question this board can answer and
    the only one that changes what anyone does today.

    may_drop=True is not the same as discarding. Dropped items stay readable in
    Intake with this reason attached, so "we checked 33 malicious packages today
    and pull none of them" remains a provable statement rather than a silence.

    A match is ACTIONED outright, with no severity test. Everywhere else on this
    board severity decides whether something is urgent; here, a package we ship
    appearing in a malware feed is the finding, and there is no version of it
    that waits until tomorrow.
    """
    if ctx.packages_pulled:
        names = ", ".join(sorted(ctx.packages_pulled)[:3])
        more = len(ctx.packages_pulled) - 3
        return GateResult(
            Disposition.ACTIONED,
            f"We pull {len(ctx.packages_pulled)} package(s) matching this malicious "
            f"package: {names}{f' +{more}' if more > 0 else ''}",
            score=1.0,
            matched_on=sorted(ctx.packages_pulled)[0],
        )
    return GateResult(
        Disposition.DROPPED,
        "Known-malicious package, but no project in the dependency inventory "
        "pulls anything matching it",
        score=0.1,
    )


def ai_relevance_gate(ctx: GateContext) -> GateResult:
    """ai_intel: may_drop=False. Either it is an AI source or it names a vector."""
    text = ctx.text.lower()
    for term in AI_TERMS:
        if term in text:
            hit = term.strip()
            if ctx.is_urgent:
                return GateResult(
                    Disposition.ACTIONED,
                    f"AI attack surface - matched on '{hit}' and rated "
                    f"{ctx.kev_label if ctx.on_kev else ctx.severity or ctx.cvss_score}",
                    score=0.8,
                    matched_on=hit,
                )
            return GateResult(
                Disposition.FILED,
                f"AI attack surface - matched on '{hit}'. Filed for the AI threats view",
                score=0.45,
                matched_on=hit,
            )
    return GateResult(
        Disposition.FILED,
        "From an AI-security source but no vector keyword. Filed - this lane never drops",
        score=0.25,
    )


# Phrases that mean "this is being used against people now". They are the
# vocabulary CISA, NCSC and the vendor press actually use, and they are the
# only signal available for a threat with no CVE to key on - which is what a
# zero-day IS. KEV and EPSS both need a CVE id, so neither can reach these.
#
# Deliberately about EXPLOITATION, not severity. "Critical" is a rating and
# every feed is full of them; "actively exploited" is an observation about the
# world. An item with no patch is still worth queueing - mitigating controls
# are a decision someone has to make, and they cannot make it from a tile they
# never looked at.
EXPLOITED_NOW = (
    "actively exploited",
    "exploited in the wild",
    "exploitation in the wild",
    "under active exploitation",
    "active exploitation",
    "actively targeted",
    "under active attack",
    "known exploited",
    "emergency directive",
    "zero-day",
    "zero day",
    "0-day",
)


# Exploitation vocabulary, shared with the situational lane. It used to be four
# phrases here and twelve in EXPLOITED_NOW, which is two lists meaning the same
# thing and drifting apart: neither carried "leveraged in attacks" or "exploited
# to take over", so "Critical Citrix NetScaler auth bypass now leveraged in
# attacks" scored 0.25 against a 0.35 threshold and was dropped by every lane.
#
# Defined below EXPLOITED_NOW and reusing it, so a phrase added for one lane is
# a phrase both lanes know.
HIGH_SIGNAL = list(EXPLOITED_NOW) + [
    "kev",
    "leveraged in attacks",
    "exploited to take over",
    "being exploited",
    "exploitation attempts",
    "in-the-wild exploitation",
]

# How news headlines say it when it is not CISA's wording: "WordPress
# RCE Flaw Draws Nearly 63,000 Attack Attempts", "Hackers Exploited Cisco SD-WAN
# Flaw to Plant Malware", "Amazon says PHP2Shell exploitation began 4 days before
# patches" and "CISA warns of hackers now exploiting critical Node2Shell flaw"
# each scored nothing for exploitation and were dropped. Ranking only: these are
# not added to EXPLOITED_NOW, so they do not raise an item on the situational
# lane. Dated, because items judged before they existed are checked again once
# (collect.regate_dropped).
HIGH_SIGNAL_ADDED = ("2026-11-03", (
    "hackers exploit",
    "attackers exploit",
    "attacker exploit",
    "threat actors exploit",
    "now exploiting",
    "start exploiting",
    "started exploiting",
    "begun exploiting",
    "attempting to exploit",
    "attempts to exploit",
    "attack attempts",
    "exploit attempts",
    "exploitation began",
    "exploitation started",
    "flaw exploited",
    "flaws exploited",
    "vulnerability exploited",
    "exploited flaw",
    "exploited vulnerabilit",
    "exploited to deploy",
    "exploited to hack",
    "exploited to steal",
    "exploited to plant",
    "exploited to install",
    "exploited to breach",
    "exploited to gain",
))
HIGH_SIGNAL += HIGH_SIGNAL_ADDED[1]


def exploited_now(text: str) -> str | None:
    """The first exploitation phrase in the text, or None."""
    hay = (text or "").lower()
    for phrase in EXPLOITED_NOW:
        if phrase in hay:
            return phrase
    return None


def situational_gate(ctx: GateContext) -> GateResult:
    """situational: no drop rule at all, and one way up.

    This is the lane that lost the breach story, so it still cannot drop
    anything. What it could not do before was RAISE anything either: it filed
    every item at a flat 0.2, which meant a CISA emergency directive about a
    zero-day under active exploitation sat at the same rank as a diversity
    report, never reached the action queue, and lost the caught tile's one
    awareness slot to a higher-scoring supply-chain item.

    A CVE-shaped board cannot see a zero-day: the KEV and EPSS gates both key
    on a CVE id, and the asset-match gate needs a resolved product. The words
    in the advisory are the only evidence there is.
    """
    hit = exploited_now(ctx.text)
    named = estate_hit(ctx.text, ctx.estate_vendors) or short_name(ctx.declared)

    # The estate changes the RANK, never the disposition. A CISA advisory about
    # something nobody here runs is still raised - somebody is being attacked
    # with it - but an advisory naming something we do run sorts above it.
    #
    # This lane could not tell the two apart at all: it read only the words in
    # the advisory, so "actively exploited, and you run it" and "actively
    # exploited, somewhere else" arrived at the same score and the page showed
    # them in arbitrary order.
    if hit:
        return GateResult(
            Disposition.ACTIONED,
            f"Reported as being exploited now - matched '{hit}'"
            + (f", estate runs {named}" if named else "")
            + ". No CVE required and none assumed",
            score=0.95 if named else 0.85,
            matched_on=hit,
        )

    # Not reported as exploited, but it names something we run. Still filed -
    # this lane drops nothing and raises nothing on a name alone - and ranked
    # above the material that names nothing of ours, so Watching is ordered by
    # what it has to do with us.
    if named:
        return GateResult(
            Disposition.FILED,
            f"Situational awareness - estate runs {named}. No drop rule on "
            "this lane; ranked above material naming nothing of ours",
            score=0.45,
        )

    return GateResult(
        Disposition.FILED,
        "Situational awareness - no drop rule on this lane. Ranked low, kept readable",
        score=0.2,
    )


def relevance_gate(ctx: GateContext) -> GateResult:
    """general_news: the only other lane allowed to drop, and it must say why."""
    score, hits = relevance_score(ctx)
    detail = ", ".join(hits) if hits else "no CVE, no asset, no vendor match"
    if score >= 0.7:
        return GateResult(Disposition.ACTIONED, f"Relevance {score:.2f} - {detail}", score=score)
    if score >= RELEVANCE_THRESHOLD:
        return GateResult(Disposition.FILED, f"Relevance {score:.2f} - {detail}", score=score)
    return GateResult(
        Disposition.DROPPED,
        f"Dropped by: general news lane - relevance {score:.2f} below "
        f"{RELEVANCE_THRESHOLD:.2f} - {detail}",
        score=score,
    )


# ---------------------------------------------------------------- lane registry


@dataclass(frozen=True)
class Lane:
    key: str
    label: str
    gate: Gate
    may_drop: bool
    gate_label: str
    description: str


LANES: dict[str, Lane] = {
    "vendor_advisory": Lane(
        "vendor_advisory", "Vendor advisories", asset_match_gate, True,
        "Asset match required",
        "Iterates over vendors in the inventory and pulls their advisory feeds. "
        "Does not wait for a news article. This is the RHEL fix.",
    ),
    "watchlist": Lane(
        "watchlist", "Sub-processor watchlist", vendor_name_gate, False,
        "Vendor name match",
        "Matches feed text against the sub-processor register by name and alias.",
    ),
    "kev_epss": Lane(
        "kev_epss", "KEV / EPSS", threshold_gate, False,
        "Threshold crossing",
        "KEV additions and EPSS movement. Never drops - a score can move overnight.",
    ),
    "ai_intel": Lane(
        "ai_intel", "AI threat intel", ai_relevance_gate, False,
        "Vector or incident",
        "New attack vectors introduced by AI, and AI security incidents in the wild.",
    ),
    "malicious_package": Lane(
        "malicious_package", "Malicious packages", malicious_package_gate, True,
        "We pull it",
        "GitHub's malware advisories, which carry the OpenSSF malicious-packages "
        "dataset across npm, PyPI, Maven, RubyGems, NuGet, Go, crates.io and "
        "Composer. ~33 a day, so the ones we do not pull are dropped with a "
        "reason and stay readable in Intake.",
    ),
    "situational": Lane(
        "situational", "Situational awareness", situational_gate, False,
        "No drop rule · raises on active exploitation",
        "No gate at all. The CISO will be asked about it; 'we did not hear' is the worse answer.",
    ),
    "general_news": Lane(
        "general_news", "General security news", relevance_gate, True,
        "Relevance score",
        "Scored on keywords, CVE presence and asset matches. Drops are recorded with reasons.",
    ),
}

LANE_ORDER = list(LANES.keys())


def apply_gate(lane_key: str, ctx: GateContext) -> GateResult:
    """Run a lane's gate and enforce the may_drop contract at the boundary.

    A gate that returns DROPPED on a lane that may not drop is a bug, not a
    decision. It is coerced to FILED rather than silently losing the item.
    """
    lane = LANES[lane_key]
    result = lane.gate(ctx)
    if result.disposition is Disposition.DROPPED and not lane.may_drop:
        return GateResult(
            Disposition.FILED,
            f"Gate returned DROPPED on a no-drop lane ({lane.label}); coerced to FILED. "
            f"Original reason: {result.reason}",
            score=result.score,
            matched_on=result.matched_on,
        )
    return result


def applicable_lanes(source_lane: str, ctx: GateContext, has_vendor_match: bool) -> list[str]:
    """Every lane that should get a look at this item, not just its source lane.

    This is the heart of the fix. Under one gate, a breach story arriving on the
    news lane is judged once and deleted. Here the same item is also seen by the
    watchlist lane if it names a sub-processor, by the KEV/EPSS lane if its CVE
    is being exploited, and by the AI lane if it describes an AI vector - and
    none of those three lanes is allowed to drop anything.

    An item is only DROPPED overall when every lane that looked at it dropped it.
    """
    lanes = [source_lane]

    if has_vendor_match and "watchlist" not in lanes:
        lanes.append("watchlist")

    on_threshold = ctx.on_kev or bool(
        ctx.cve_id and ctx.epss_crossings and ctx.cve_id in ctx.epss_crossings
    )
    if on_threshold and "kev_epss" not in lanes:
        lanes.append("kev_epss")

    text = ctx.text.lower()
    if "ai_intel" not in lanes and any(term in text for term in AI_TERMS):
        lanes.append("ai_intel")

    return lanes


# Best-first: what an item's overall disposition is, given several lane verdicts.
DISPOSITION_RANK = {
    Disposition.ACTIONED.value: 3,
    Disposition.FILED.value: 2,
    Disposition.DROPPED.value: 1,
}


def effective_disposition(dispositions: list[str]) -> str:
    """The strongest verdict any lane reached. Dropped only if all lanes dropped."""
    if not dispositions:
        return Disposition.DROPPED.value
    return max(dispositions, key=lambda d: DISPOSITION_RANK.get(d, 0))


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def extract_cve(text: str) -> str | None:
    m = CVE_RE.search(text or "")
    return m.group(0).upper() if m else None
