"""SQLAlchemy models: the database schema.

The `asset` / `finding` / `coverage` shapes are the swap boundary: replacing
seed/mock_assets.py with a Rapid7 + Device42 collector must not change them.
"""
from __future__ import annotations

import enum
from datetime import date, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


# ---------------------------------------------------------------- enums


class Plane(str, enum.Enum):
    CORPORATE = "corporate"
    PRODUCT = "product"


class Confidence(str, enum.Enum):
    VULNERABLE = "vulnerable"
    PRESENT_VERSION_UNKNOWN = "present_version_unknown"
    NOT_SCANNED = "not_scanned"
    OUTSIDE_TOOLSET = "outside_toolset"
    CONFIRMED_ABSENT = "confirmed_absent"


class Disposition(str, enum.Enum):
    ACTIONED = "actioned"  # on the board, needs a human
    FILED = "filed"        # visible, ranked low, no action
    DROPPED = "dropped"    # not shown by default - reason ALWAYS recorded


# The two states that count as an answer. Everything else is an unknown.
ANSWERABLE = {Confidence.VULNERABLE, Confidence.CONFIRMED_ABSENT}

# UI metadata, kept beside the enum so the palette and the logic cannot drift.
CONFIDENCE_UI = {
    Confidence.VULNERABLE: {
        "key": "bad", "label": "Vulnerable", "short": "Vulnerable",
        "color": "var(--bad)", "cls": "c-bad",
    },
    Confidence.PRESENT_VERSION_UNKNOWN: {
        "key": "unk1", "label": "Present, version unknown", "short": "Present, ver. ?",
        "color": "var(--unk-1)", "cls": "c-unk1",
    },
    Confidence.NOT_SCANNED: {
        "key": "unk2", "label": "Not scanned - no coverage", "short": "Not scanned",
        "color": "var(--unk-2)", "cls": "c-unk2",
    },
    Confidence.OUTSIDE_TOOLSET: {
        "key": "unk3", "label": "Unknown - outside toolset", "short": "Outside toolset",
        "color": "var(--unk-3)", "cls": "c-unk3",
    },
    Confidence.CONFIRMED_ABSENT: {
        "key": "good", "label": "Confirmed absent", "short": "Confirmed absent",
        "color": "var(--good)", "cls": "c-good",
    },
}


def _now() -> datetime:
    return datetime.utcnow()


# ---------------------------------------------------------------- collection


class Source(Base):
    __tablename__ = "source"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    lane: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(10))  # api | rss | json
    url: Mapped[str] = mapped_column(String(500))
    auth_kind: Mapped[str] = mapped_column(String(30), default="none")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_item_count: Mapped[int] = mapped_column(Integer, default=0)

    items: Mapped[list["Item"]] = relationship(back_populates="source")


class SourceRun(Base):
    """One row each time a feed is read. `Source` keeps only its latest run, so
    a feed that failed three days last week looked the same as one that never
    has. A day with no row is a day the feed was not read, which the Collection
    page draws apart from a failure (app/routes/insights.feed_history)."""
    __tablename__ = "source_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(120), index=True)
    ran_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    status: Mapped[str] = mapped_column(String(20))  # ok | partial | error
    item_count: Mapped[int] = mapped_column(Integer, default=0)
    # Written by seed/feed_history_demo.py, never by a real run; the page says so.
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)


class Item(Base):
    __tablename__ = "item"
    __table_args__ = (UniqueConstraint("source_id", "external_id", name="uq_item_source_ext"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("source.id"))
    external_id: Mapped[str] = mapped_column(String(300))
    title: Mapped[str] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(String(800), nullable=True)
    # Indexed because it is what every range control on the board filters on -
    # `published_since` puts this column in the WHERE clause of the wall, the
    # intake page, the analyst table and the intel page alike.
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True, index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    content_hash: Mapped[str] = mapped_column(String(64))
    cve_id: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    # The prefix a COLLECTOR prepended to the title, when it did. NVD titles
    # read "Oracle Agile Product Lifecycle Management: <description>", and that
    # first half is a label this codebase wrote from the CVE's CPE data - not a
    # sentence the source published. Kept so a gate can tell the two apart.
    label: Mapped[str | None] = mapped_column(String(200), nullable=True)

    source: Mapped[Source] = relationship(back_populates="items")
    dispositions: Mapped[list["ItemDisposition"]] = relationship(
        back_populates="item", cascade="all, delete-orphan"
    )


class ItemDisposition(Base):
    """Every DROPPED row carries a human-readable reason. Rows go only with
    their item, after a year (app/jobs/retention.py)."""

    __tablename__ = "item_disposition"
    # Index joins by item and counts by lane and disposition.
    __table_args__ = (
        Index("ix_disp_item", "item_id"),
        Index("ix_disp_lane_disp", "lane", "disposition"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"))
    lane: Mapped[str] = mapped_column(String(40))
    disposition: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    decided_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    reinstated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reinstated_by: Mapped[str | None] = mapped_column(String(80), nullable=True)

    item: Mapped[Item] = relationship(back_populates="dispositions")


class ItemCve(Base):
    """Every CVE an item covers, not only the one it is keyed by.

    An advisory names several CVEs -- RHSA-2026:85773 covers nine -- but an
    Item keeps one in `cve_id`, and the Cve table remembers only the LATEST
    advisory per CVE (Red Hat ships one CVE in several RHSAs). So "are we
    vulnerable to RHSA-2026:85773?" could reach one of its nine CVEs. This
    keeps the whole list, written at collection from what the feed said.
    """

    __tablename__ = "item_cve"
    __table_args__ = (UniqueConstraint("item_id", "cve_id", name="uq_item_cve"),
                      Index("ix_item_cve_cve", "cve_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"), index=True)
    cve_id: Mapped[str] = mapped_column(String(32))


class AiNewsScan(Base):
    """One news item the AI was asked to read for package names.

    The memory that stops a re-collection asking again: an item with an "ok"
    row is never sent twice, whether or not it named a package -- most do not,
    and "asked, found nothing" has to be remembered as firmly as a find. An
    "error" row (timeout, bad JSON) is retried on later runs, up to
    app/core/package_news.MAX_ATTEMPTS, so one bad article cannot keep taking
    a place in every run's cap. A TIMEOUT is counted apart, in `timeouts`,
    with a higher limit: a slow model is not an article it cannot answer.
    See app/core/package_news.py.
    """

    __tablename__ = "ai_news_scan"

    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"), unique=True)
    status: Mapped[str] = mapped_column(String(10))          # ok | error
    asked_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    model: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # The item's content_hash when it was read: what the answer is about.
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    timeouts: Mapped[int] = mapped_column(Integer, default=0)
    found: Mapped[int] = mapped_column(Integer, default=0)
    # What the model named that failed the checks, and why: [{"package",
    # "reason"}]. Kept so "the AI said X and we threw it away" is provable
    # rather than a silence. Model text, so truncated and never trusted.
    discarded: Mapped[list | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class AiPackageMention(Base):
    """A package a news article names, as read out of it by the AI.

    AI-DERIVED, and every row says so wherever it is shown. Nothing reaches
    this table unless the quote it came with appears word for word in the
    article and contains the package name (package_news.validate), so each row
    is a sentence the SOURCE published -- the model only pointed at it.

    `status`, `matched_projects` and the confirmation are filled in afterwards
    by matching against the dependency inventory, which happens here, locally:
    nothing about what the organisation pulls is ever sent to the model.
    """

    __tablename__ = "ai_package_mention"
    __table_args__ = (
        UniqueConstraint("item_id", "registry", "package", name="uq_ai_pkg_mention"),
        Index("ix_ai_pkg_package", "package"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"), index=True)
    registry: Mapped[str] = mapped_column(String(20))        # package_news.REGISTRIES
    package: Mapped[str] = mapped_column(String(214))        # npm's own limit
    versions: Mapped[list] = mapped_column(JSON, default=list)  # [] = none named
    claim: Mapped[str] = mapped_column(String(20))           # package_news.CLAIMS
    quote: Mapped[str] = mapped_column(Text)
    # The feed's name at the time, so the attribution survives a source rename.
    source: Mapped[str | None] = mapped_column(String(120), nullable=True)
    model: Mapped[str | None] = mapped_column(String(60), nullable=True)
    extracted_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    # "new" until matched; then whether we pull it.
    status: Mapped[str] = mapped_column(String(20), default="new")
    matched_projects: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # An OSV or GitHub advisory for the same package, once one exists.
    confirmed_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    confirmed_url: Mapped[str | None] = mapped_column(String(800), nullable=True)


# ---------------------------------------------------------------- vulnerability data


class Cve(Base):
    __tablename__ = "cve"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    # Indexed for Freshness's max(published_at): without it, every load of that
    # page read all 24k rows to find one date (39 ms of its 0.21 s).
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # Who scored it, where it was not the CVE record itself: "Red Hat" when NVD
    # has not scored a CVE yet and Red Hat has (app/jobs/enrich.py). Cleared
    # the moment a feed writes the record's own score. None = the record's.
    cvss_source: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # When Red Hat was last asked, so a CVE it does not score is not asked
    # again every morning.
    cvss_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    product: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    fixed_versions: Mapped[list | None] = mapped_column(JSON, nullable=True)
    affected_ranges: Mapped[list | None] = mapped_column(JSON, nullable=True)
    advisory_id: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # Indexed: Intel looks every vendor advisory up by URL, and
    # without it each call scanned all 48k CVE rows, ~10s on a cold start.
    advisory_url: Mapped[str | None] = mapped_column(String(800), nullable=True, index=True)
    origin: Mapped[str | None] = mapped_column(String(60), nullable=True)
    # Red Hat's own record of the CVE for RHEL (collectors/redhat.cve_record):
    # every binary package its fixes shipped, the packages it still lists as
    # unfixed per RHEL release, and when it was asked. What lets a RHEL host
    # with none of those packages read "not affected" rather than "present,
    # version unknown" off its operating-system entry.
    redhat_record: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class EpssScore(Base):
    """Append-only. This table IS the movers panel - never overwrite a row.
    Days older than 45 are pruned (app/jobs/retention.py), each CVE's newest
    row always kept; nothing reads further back than 30."""

    __tablename__ = "epss_score"
    __table_args__ = (UniqueConstraint("cve_id", "as_of_date", name="uq_epss_cve_date"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), index=True)
    # Indexed for Freshness's max(as_of_date): the uq_epss_cve_date index leads
    # with cve_id, so it cannot answer that, and the scan read 382k rows.
    as_of_date: Mapped[date] = mapped_column(Date, index=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class KevEntry(Base):
    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    vendor: Mapped[str | None] = mapped_column(String(160), nullable=True)
    product: Mapped[str | None] = mapped_column(String(200), nullable=True)
    name: Mapped[str | None] = mapped_column(Text, nullable=True)
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    known_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    # Which catalogue asserted exploitation. "cisa" is the conservative,
    # government-confirmed one; "vulncheck" is sourced more widely and usually
    # earlier. `on_kev` treats both as exploited - that is the point of adding
    # the second - but an analyst pushing back on a ticket deserves to know
    # which claim they are being shown, so it is recorded rather than merged.
    source: Mapped[str] = mapped_column(String(20), default="cisa")


# ---------------------------------------------------------------- estate (swap boundary)


class Asset(Base):
    """Mock now, Rapid7 + Device42 later. Do not change this shape when swapping."""

    __tablename__ = "asset"
    # Cover the product rollup and its distinct host counts.
    __table_args__ = (
        Index("ix_asset_vendor_product_host", "vendor", "product", "hostname"),
        # Support distinct host counts by plane.
        Index("ix_asset_plane_host", "plane", "hostname"),
        # max(last_scanned_at) -- the newest scan, which is part of the
        # inventory signature (software register + Freshness memo). 50ms of
        # scanning without it, instant with it.
        #
        # NOT (hostname, last_scanned_at): built for Freshness's per-host
        # GROUP BY, SQLite would choose it for the Wall's
        # DISTINCT-hostname queries too, where it is far worse (33 -> 221ms).
        # An index not LED by hostname is never chosen for those. Freshness
        # instead remembers its per-host list until the inventory changes.
        Index("ix_asset_last_scanned", "last_scanned_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(120), index=True)
    # Wide enough for IPv6. Nullable: an asset can be known by name with no
    # address recorded, and a missing address must never drop the host.
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # The console's own asset id. Not the identity we key on (see hostname), but
    # the only way to join back to anything else Rapid7 says about this host.
    console_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    # The console's site name, e.g. "Demo Internal - Gateway". Wide because the real
    # names are descriptive; a host in several sites is filed under the
    # smallest, see inventory.choose_primary_sites.
    site: Mapped[str] = mapped_column(String(120))
    plane: Mapped[str] = mapped_column(String(20))
    vendor: Mapped[str] = mapped_column(String(120), index=True)
    product: Mapped[str] = mapped_column(String(160), index=True)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    source_system: Mapped[str] = mapped_column(String(40))
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    agent_present: Mapped[bool] = mapped_column(Boolean, default=False)
    credentialed_scan: Mapped[bool] = mapped_column(Boolean, default=False)
    # The console's own assessedForVulnerabilities. Nullable on purpose: NULL
    # means "the console did not say", which is not the same as False, and only
    # an explicit False is allowed to withdraw a coverage claim.
    assessed_for_vulns: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Use the host OS to scope fixes when package versions lack a release marker.
    os_release: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # The NIC's hardware address. An IP is leased and a hostname is a label,
    # but a MAC is the closest thing the console reports to a machine's
    # identity - which is what _disambiguate_hostnames actually needs.
    mac_address: Mapped[str | None] = mapped_column(String(32), nullable=True)


def covered_asset_clause():
    """SQL twin of `confidence._is_covered`, for the by-site coverage tiles.

    Kept as one function because it was written out twice, in two routes, and a
    predicate that says "we could have found it here" is exactly the kind that
    must not quietly differ between the page that reports coverage and the
    resolver that acts on it. tests/test_site_coverage.py asserts the two
    agree over the whole truth table.
    """
    from sqlalchemy import and_, or_

    return and_(
        Asset.assessed_for_vulns.isnot(False),
        or_(Asset.credentialed_scan.is_(True), Asset.agent_present.is_(True)),
    )


class ExternalVerdict(Base):
    """What another tool already concluded about a host and a CVE.

    Advisory cross-check ONLY. Nothing here changes a confidence state: the
    point is to find out where our matching and the scanner's disagree, and a
    reconciliation that silently rewrote one side would answer nothing.
    """

    __tablename__ = "external_verdict"
    __table_args__ = (
        UniqueConstraint("source", "hostname", "cve_id", name="uq_verdict_host_cve"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(40), index=True)
    hostname: Mapped[str] = mapped_column(String(120), index=True)
    cve_id: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(20))  # vulnerable | invulnerable
    # The product Rapid7's check was about, read from the check id
    # ("microsoft-edge-cve-2026-78985" -> "microsoft-edge"). Without it a shared
    # Chromium CVE looks like a disagreement when the two sides are simply
    # talking about different browsers.
    their_product: Mapped[str | None] = mapped_column(String(80), nullable=True)
    # How many console asset records agreed on this, for the merged hostnames.
    asset_records: Mapped[int] = mapped_column(Integer, default=1)
    collected_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class Coverage(Base):
    """What the toolset can SEE. Drives OUTSIDE_TOOLSET vs CONFIRMED_ABSENT."""

    __tablename__ = "coverage"
    __table_args__ = (UniqueConstraint("vendor", "product", name="uq_coverage_vp"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    vendor: Mapped[str] = mapped_column(String(120), index=True)
    product: Mapped[str] = mapped_column(String(160), index=True)
    can_fingerprint: Mapped[bool] = mapped_column(Boolean, default=False)
    scanner: Mapped[str | None] = mapped_column(String(60), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class AssetSite(Base):
    """Which console sites a host actually belongs to.

    `Asset.site` holds ONE site per host - the smallest one it belongs to, so
    that every per-host figure on the board stays a partition and no machine is
    counted twice. That is right for totals and wrong for a site chart: a host
    in both "Demo External - Hosting" and "Demo External - All Addresses" is placed in one
    of them, and the other renders with no hosts at all. The console said five
    assets; the board said the site was empty.

    So membership is kept separately. It is the console's own answer, and it
    does not have to sum to the host count - a host in two sites appears under
    both, which is the true statement.
    """

    __tablename__ = "asset_site"
    __table_args__ = (
        UniqueConstraint("hostname", "site", name="uq_asset_site"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(120), index=True)
    site: Mapped[str] = mapped_column(String(120), index=True)


class FindingState(str, enum.Enum):
    """What a human has decided about a finding.

    Accepting risk must never make a finding vanish - that would rebuild the
    exact failure this board was built to fix, one level up. An accepted
    finding stays visible, keeps its evidence, records who accepted it and
    why, and carries a review date so the decision expires rather than rots.
    """

    OPEN = "open"          # nobody has decided anything
    ACCEPTED = "accepted"  # risk consciously accepted, with a reason and a date
    CLOSED = "closed"      # remediated or no longer applicable


class Finding(Base):
    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("cve_id", "plane", name="uq_finding_cve_plane"),
        # Support confidence counts by plane.
        Index("ix_finding_plane_conf", "plane", "confidence"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), index=True)
    plane: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[str] = mapped_column(String(40))
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    why: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_team: Mapped[str | None] = mapped_column(String(80), nullable=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now)
    # Indexed for Freshness's max(last_seen) -- the third full scan on that page.
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)

    # Human disposition. Advisory only: this records a decision, it does not
    # act on one. A finding is never deleted or hidden by it.
    state: Mapped[str] = mapped_column(String(20), default=FindingState.OPEN.value)
    state_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    state_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    state_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # When an acceptance should be looked at again. Acceptance without an
    # expiry is how a risk decision quietly becomes permanent.
    review_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DecisionHistory(Base):
    """Every decision ever made on a finding, oldest first.

    Finding.state_* holds only the latest: a reopen overwrote who had accepted
    it and folded the old reason into text. This table is appended to on every
    decide and never updated, so who decided what, when and why survives."""

    __tablename__ = "decision_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"), index=True)
    cve_id: Mapped[str] = mapped_column(String(30))
    state: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    by: Mapped[str] = mapped_column(String(80))
    at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    review_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


# ---------------------------------------------------------------- supply chain


class Vendor(Base):
    __tablename__ = "vendor"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    touches: Mapped[str | None] = mapped_column(Text, nullable=True)
    tier: Mapped[int] = mapped_column(Integer, default=3)
    owner_team: Mapped[str | None] = mapped_column(String(80), nullable=True)
    category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class VendorMatch(Base):
    __tablename__ = "vendor_match"
    __table_args__ = (UniqueConstraint("item_id", "vendor_id", name="uq_vmatch"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"))
    vendor_id: Mapped[int] = mapped_column(ForeignKey("vendor.id"))
    matched_on: Mapped[str] = mapped_column(String(160))
    # Did the supplier's name appear in text the SOURCE published, or only in
    # the label we prepended? "The article names Oracle" and "the CVE record
    # attributes this to Oracle" are different claims and rank differently.
    in_published_text: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class AdvisoryCoverage(Base):
    """Advisory feeds vs estate - the RHEL-shaped gap panel."""

    __tablename__ = "advisory_coverage"

    id: Mapped[int] = mapped_column(primary_key=True)
    vendor: Mapped[str] = mapped_column(String(120), unique=True)
    footprint_label: Mapped[str] = mapped_column(String(80))
    footprint_count: Mapped[int] = mapped_column(Integer, default=0)
    feed_wired: Mapped[bool] = mapped_column(Boolean, default=False)
    feed_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------- workflow


class Action(Base):
    __tablename__ = "action"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("finding.id"), nullable=True)
    item_id: Mapped[int | None] = mapped_column(ForeignKey("item.id"), nullable=True)
    priority: Mapped[str] = mapped_column(String(4))  # P1|P2|P3
    title: Mapped[str] = mapped_column(Text)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ticket_ref: Mapped[str | None] = mapped_column(String(40), nullable=True)
    state: Mapped[str] = mapped_column(String(20), default="open")
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class JobRun(Base):
    """A record of every pipeline run - the basis for catching up after downtime.

    Without this the scheduler is a fixed 06:00 cron, which on a laptop that is
    shut overnight fires never: APScheduler does not run missed jobs, it just
    waits for the next occurrence. Knowing when the pipeline last SUCCEEDED is
    what lets startup decide whether it owes a run.
    """

    __tablename__ = "job_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    job: Mapped[str] = mapped_column(String(40), index=True)
    trigger: Mapped[str] = mapped_column(String(20))   # manual | scheduled | catchup
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="running")  # running|ok|error
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Referral(Base):
    __tablename__ = "referral"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(Text)
    raised_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    team: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(20), default="open")
    last_chased_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


# ------------------------------------------------- third-party software review
# Analyst judgement about installed software, for the Software page. Like
# item_disposition this is irreplaceable: nothing upstream can rebuild it, and a
# re-collection must never silently overwrite it. So it is keyed on the software
# ITSELF (vendor + product) rather than on a row id from the asset table, which
# is truncated and rewritten by every inventory pull.


class SoftwareVerdict(str, enum.Enum):
    ACCEPTABLE = "acceptable"
    QUESTIONABLE = "questionable"
    UNWANTED = "unwanted"


class SoftwareClassification(Base):
    """One analyst verdict on one product, for one part of the estate.

    Scoped by `host_kind` because the same software is a different decision in
    different places: Chrome on a laptop is ordinary, Chrome on a database
    server wants a reason. 'all' is the catch-all for software whose verdict
    does not depend on where it is installed.

    There is deliberately NO 'unreviewed' verdict. Unreviewed is the absence of
    a row, so the page can always say how much of the estate has actually been
    looked at -- a stored 'unreviewed' would be indistinguishable from a real
    decision that happened to land there.
    """

    __tablename__ = "software_classification"
    __table_args__ = (
        # One verdict per product per scope. The upsert in routes/software.py
        # relies on this: without it a double-click writes two verdicts and the
        # page shows whichever the query happens to return first.
        UniqueConstraint("vendor_key", "product_key", "host_kind",
                         name="uq_software_class_scope"),
        Index("ix_software_class_lookup", "product_key", "vendor_key"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # The canonicalised forms (core.matching.vendor_key / product_key), so a
    # verdict survives the vendor string changing case or punctuation between
    # console pulls. The display forms are kept alongside for the UI.
    vendor_key: Mapped[str] = mapped_column(String(120), index=True)
    product_key: Mapped[str] = mapped_column(String(160), index=True)
    vendor: Mapped[str] = mapped_column(String(120))
    product: Mapped[str] = mapped_column(String(160))
    host_kind: Mapped[str] = mapped_column(String(20), default="all")
    verdict: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_by: Mapped[str] = mapped_column(String(80))
    decided_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class SoftwareDependency(Base):
    """"This software is here because something else needs it."

    Nothing in Rapid7, NinjaOne or Freshservice records that Apache NiFi wants
    Chrome installed, so this is entered by hand and is the only place that
    knowledge exists. It is not a classification: a dependency explains WHY
    something is present, which is usually the evidence for a verdict rather
    than the verdict itself.

    The hosts it applies to are named here rather than reusing the page's
    endpoint/server split, because a dependency is a fact about specific
    machines and does not follow that boundary. Either form may be used:
      host_pattern  -- wildcards over the short host name, for a named estate
                       (`demo-dc-*`; commas between alternatives). Not a regex:
                       see _dep_matches for why.
      host_list     -- explicit short host names, for a handful of machines
    Both empty means the dependency applies wherever the software is found.
    """

    __tablename__ = "software_dependency"
    __table_args__ = (
        Index("ix_software_dep_lookup", "product_key", "vendor_key"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    vendor_key: Mapped[str] = mapped_column(String(120), index=True)
    product_key: Mapped[str] = mapped_column(String(160), index=True)
    vendor: Mapped[str] = mapped_column(String(120))
    product: Mapped[str] = mapped_column(String(160))
    # What needs it. Free text, because the thing requiring it is not always
    # something the console can see -- it may be an application, a vendor
    # support requirement or a contractual one.
    required_by: Mapped[str] = mapped_column(String(200))
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    host_pattern: Mapped[str | None] = mapped_column(String(200), nullable=True)
    host_list: Mapped[list | None] = mapped_column(JSON, nullable=True)
    recorded_by: Mapped[str] = mapped_column(String(80))
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


# ---------------------------------------------------------------- AI usage


class AiUsage(Base):
    """One OpenAI call: when, for which feature, and the tokens OpenAI reported
    (app/core/ai_usage.py). Written by brief_ai.post for every
    caller; read by the Collection page's "AI usage" tile. Tokens only -- no
    price is configured, so nothing here is a cost."""

    __tablename__ = "ai_usage"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    feature: Mapped[str] = mapped_column(String(30))      # ai_usage.FEATURES
    model: Mapped[str | None] = mapped_column(String(60), nullable=True)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    # False: OpenAI did not answer (timeout, HTTP error, unreadable body).
    ok: Mapped[bool] = mapped_column(Boolean, default=True)


# ---------------------------------------------------------------- article check


class ArticleCheck(Base):
    """One "is this us?" check of an article (app/core/article_check.py).

    Kept, unlike AI chats: the answer to "are we vulnerable to the thing in
    this article?" is something the team comes back to and shows other people,
    so every check is listed on the Article check page for the whole team, with
    who ran it. `result` is what the page draws, including the map from
    HOST-n placeholders to real names -- the database holds real hostnames
    throughout already, and it lives outside OneDrive."""

    __tablename__ = "article_check"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Who ran it: the key the daily limit counts against (verified email
    # behind Cloudflare Access), and the name the page shows.
    owner_key: Mapped[str] = mapped_column(String(200), index=True)
    owner_name: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(12), default="queued")   # queued|running|done|failed
    stage: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # False when it failed before any AI call (a link that would not load):
    # those do not use up one of the day's checks.
    counted: Mapped[bool] = mapped_column(Boolean, default=True)
    input_kind: Mapped[str] = mapped_column(String(8))                  # url | text
    source_url: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    title: Mapped[str | None] = mapped_column(String(300), nullable=True)
    article_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    exposure: Mapped[str | None] = mapped_column(String(20), nullable=True)
    dashboard: Mapped[str | None] = mapped_column(String(24), nullable=True)
    headline: Mapped[str | None] = mapped_column(Text, nullable=True)
    profile: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    model: Mapped[str | None] = mapped_column(String(60), nullable=True)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    # Taken off the list by its owner. Hidden, not erased: the
    # day's allowance still counts it, so deleting cannot buy more checks.
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deleted_by: Mapped[str | None] = mapped_column(String(200), nullable=True)


# ---------------------------------------------------------------- tracked events


class TrackedEvent(Base):
    """A flaw the team follows over days or weeks
    (app/core/tracked_events.py): Brotli, say, across every feed that writes
    about it, with our exposure and the team's own notes on one timeline.

    Human data: never pruned (app/jobs/retention.py) and carried by the
    history export (app/core/transfer.py)."""

    __tablename__ = "tracked_event"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(16), default="watching")  # watching|action|closed
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    created_by: Mapped[str] = mapped_column(String(80))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # When the newest development landed, and when someone last opened the
    # event: the nav badge and the Wall tile count events where the first is
    # later than the second.
    last_development_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # The AI's "what changed" for the newest day with news, with the quotes it
    # rests on (validated against the articles, like package_news).
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    summary_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrackedAnchor(Base):
    """What ties news and records to an event: a CVE id, an alias the press
    uses ("HTTP2Shell"), or a product name."""

    __tablename__ = "tracked_anchor"
    __table_args__ = (UniqueConstraint("event_id", "kind", "value", name="uq_tracked_anchor"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("tracked_event.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))       # cve | alias | product
    value: Mapped[str] = mapped_column(String(120))
    added_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    added_by: Mapped[str] = mapped_column(String(80))


class TrackedDevelopment(Base):
    """One thing that happened to an event: an article or advisory, a KEV
    listing, an EPSS jump, an NVD score, a change in our exposure. Unique per
    event and key, so the step that finds them can run every refresh."""

    __tablename__ = "tracked_development"
    __table_args__ = (UniqueConstraint("event_id", "key", name="uq_tracked_dev"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("tracked_event.id"), index=True)
    key: Mapped[str] = mapped_column(String(200))        # item:123, kev:CVE-..:cisa, ...
    kind: Mapped[str] = mapped_column(String(12))        # news|advisory|kev|epss|nvd|exposure
    at: Mapped[datetime] = mapped_column(DateTime, index=True)
    found_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    title: Mapped[str] = mapped_column(Text)
    source: Mapped[str | None] = mapped_column(String(120), nullable=True)
    url: Mapped[str | None] = mapped_column(String(800), nullable=True)
    item_id: Mapped[int | None] = mapped_column(ForeignKey("item.id"), nullable=True, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(30), nullable=True)
    # cve | alias | ai: how an article was tied to the event. "ai" carries
    # the sentence the model pointed at, checked word for word.
    matched_by: Mapped[str | None] = mapped_column(String(8), nullable=True)
    quote: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class TrackedNote(Base):
    """What the team did and said: "raised to Workplace IT #INC123456". Kept for
    good; ticket references are lifted out so they can be searched."""

    __tablename__ = "tracked_note"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("tracked_event.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    created_by: Mapped[str] = mapped_column(String(80))
    created_by_key: Mapped[str] = mapped_column(String(200))
    text: Mapped[str] = mapped_column(Text)
    tickets: Mapped[list | None] = mapped_column(JSON, nullable=True)
    edited_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrackedAiCheck(Base):
    """An alias-only article the AI was asked about for one event: asked once,
    whatever the answer, so a busy story cannot run up the bill."""

    __tablename__ = "tracked_ai_check"
    __table_args__ = (UniqueConstraint("event_id", "item_id", name="uq_tracked_ai_check"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("tracked_event.id"), index=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("item.id"), index=True)
    asked_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    status: Mapped[str] = mapped_column(String(10))      # yes | no | error
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------- raising to


class RaisingVersion(Base):
    """One saved version of the "raising to" matrix (app/core/raising.py): who
    an issue goes to, by area and level. The whole matrix is one JSON
    document, saved whole each time, so its shape can grow (new areas, new
    levels, new rules) without a migration, and every version is kept: the
    newest is the matrix, the rest are its history and can be restored."""

    __tablename__ = "raising_version"

    id: Mapped[int] = mapped_column(primary_key=True)
    saved_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    saved_by: Mapped[str] = mapped_column(String(80))
    data: Mapped[dict] = mapped_column(JSON)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------- Patch Tuesday


class PatchTuesdayMonth(Base):
    """One Microsoft monthly release, as Reports -> Patch Tuesday draws it
    (app/core/patch_tuesday.py). Built from Microsoft's own CVRF document for
    the month ("2026-Nov"), re-read while Microsoft keeps revising it, with
    our hosts, the month's articles and the AI write-up beside it. JSON
    columns so the breakdown can grow without a migration."""

    __tablename__ = "patch_tuesday_month"

    id: Mapped[str] = mapped_column(String(12), primary_key=True)     # "2026-Nov"
    released_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    msrc_revised_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    built_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    data: Mapped[dict] = mapped_column(JSON)
    exposure: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    exposure_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    articles: Mapped[list | None] = mapped_column(JSON, nullable=True)
    ai: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ai_basis: Mapped[str | None] = mapped_column(String(64), nullable=True)


class PatchTuesdayProgress(Base):
    """How many of our hosts still lacked a month's patches, one row per
    month per day the step ran: the day 0 / +7 / +14 / +30 line. It cannot be
    rebuilt afterwards (Rapid7 only says what is open now), so it is kept."""

    __tablename__ = "patch_tuesday_progress"
    __table_args__ = (UniqueConstraint("month", "day", name="uq_pt_progress_day"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    month: Mapped[str] = mapped_column(String(12), index=True)
    day: Mapped[date] = mapped_column(Date)
    open_hosts: Mapped[int] = mapped_column(Integer, default=0)
    open_pairs: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
