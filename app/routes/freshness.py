"""/api/freshness - when every input to this board last produced data.

The question this answers is "is what I am looking at current", and it cannot
be answered by one timestamp. The board is a pipeline: a feed is polled, an
estate is swept, findings are resolved, a queue is rebuilt. Any one of those
can stop without the others noticing, and the screen looks identical either
way - the same failure mode as a dropped item with no reason.

TWO AGES, DELIBERATELY. Every resource reports both:

  collected_at - when WE last went and got it.
  data_as_of   - how current the thing we got actually is.

They are not the same, and conflating them is how a board lies while every
number on it is technically true. A console sweep that ran ten minutes ago
still reports hosts Rapid7 last scanned five weeks ago. An EPSS file downloaded
this morning carries yesterday's model run. "Collected 10m ago" is reassuring
and, on its own, not an answer.

The headline is therefore the OLDEST critical input, not the newest anything:
the board is exactly as current as the stalest thing it depends on.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.lanes import LANES
from app.db import get_session
from app.models import (
    Action,
    Asset,
    Cve,
    EpssScore,
    Finding,
    JobRun,
    KevEntry,
    Source,
)
from app.routes.health import STALE_AFTER, age_label, on_demand_sources

router = APIRouter()

# What each resource is allowed to be before the page calls it stale. These are
# budgets, not SLAs: they say how long this board can go without the input
# before what it shows stops being trustworthy.
#
# A resource is CRITICAL when a number on the wall becomes wrong - not merely
# missing - if it goes stale. The estate is critical because every percentage
# is per-host. The feeds are critical because a CVE nobody collected cannot be
# resolved against anything. EOL and reconcile are corroboration: valuable, and
# their absence does not make another number untrue.
BUDGETS: dict[str, dict] = {
    "inventory":    {"hours": 26, "critical": True},
    "console_scan": {"hours": 24 * 14, "critical": True},
    "pipeline":     {"hours": 26, "critical": True},
    "feeds":        {"hours": 26, "critical": True},
    "findings":     {"hours": 26, "critical": True},
    "queue":        {"hours": 26, "critical": True},
    "nvd":          {"hours": 24 * 3, "critical": False},
    "kev":          {"hours": 24 * 21, "critical": False},
    "epss":         {"hours": 24 * 3, "critical": False},
    "reconcile":    {"hours": 24 * 7, "critical": False},
    "eol-check":    {"hours": 24 * 30, "critical": False},
    "audit-absent": {"hours": 24 * 30, "critical": False},
    "accuracy-check": {"hours": 24 * 30, "critical": False},
    # Reports -> Patch Tuesday: the last step of the full refresh.
    "patch-tuesday": {"hours": 24 * 3, "critical": False},
}

DEFAULT_BUDGET = {"hours": 26, "critical": False}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _hours(then: datetime | None, now: datetime) -> float | None:
    if then is None:
        return None
    return round((now - then).total_seconds() / 3600, 1)


def _as_datetime(value):
    """KEV and EPSS store dates, not datetimes. Compare like with like."""
    if value is None or isinstance(value, datetime):
        return value
    return datetime.combine(value, datetime.min.time())


def _last_run(session: Session, job: str) -> JobRun | None:
    return (
        session.execute(
            select(JobRun)
            .where(JobRun.job == job)
            .order_by(JobRun.started_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def _data_run(session: Session, job: str) -> tuple[JobRun | None, JobRun | None]:
    """The run the DATA came from, and any newer attempt that failed after it.

    Not the same thing as the latest run. These jobs write only when they
    finish, so a failed attempt leaves the previous successful run's data in
    place -- and judging currency by the latest run's status reported that data
    as stale the moment anything after it failed.

    Found the hard way: an inventory run orphaned by a test (started, then its
    thread died with the test client) was marked `error`, and the headline of
    this page became "1 stale -- Rapid7 estate sweep" while the estate figures
    were from a clean sweep that morning. A false stale is the same lie as a
    false fresh, told in the other direction.

    The failure is not hidden: it comes back as the second value, and the row
    says so. And if there has NEVER been a successful run, the failure is what
    is returned, so the row is stale -- there is no data to be current.
    """
    latest = _last_run(session, job)
    if latest is None or latest.status in ("ok", "degraded", "running"):
        return latest, None
    success = session.execute(
        select(JobRun)
        .where(JobRun.job == job, JobRun.status.in_(("ok", "degraded")))
        .order_by(JobRun.started_at.desc())
        .limit(1)
    ).scalars().first()
    return (success or latest), (latest if success else None)


def _retry_note(failed: JobRun | None) -> str | None:
    if failed is None:
        return None
    when = (failed.finished_at or failed.started_at)
    why = (failed.error or "no reason recorded").split(".")[0][:140]
    return (f"A later attempt ({when:%d %b %H:%M}) failed: {why}. "
            "The figures are from the last successful run.")


# ------------------------------------------------------------- the runbook
#
# The morning sequence, on the page rather than in somebody's head.
#
# ORDER IS NOT COSMETIC. The estate has to be swept BEFORE findings are
# resolved, because a finding counts hosts: resolve first and every percentage
# on the wall silently describes yesterday's estate while looking exactly as
# confident. That mistake was made during this board's own build and cost a
# second resolve to undo. Reconcile runs LAST for the same reason in reverse -
# it compares our verdicts against the console's, and running it against a
# half-refreshed board reports a disagreement that is really a timing gap.
#
# `due` is computed from the run history, not written down here, so the page
# says what today needs rather than what a normal morning needs.
RUNBOOK = (
    {
        "step": 1,
        "job": "inventory",
        # The key /api/run/<step> is addressed by. Same string, stated
        # once, so a button cannot point at a step that does not exist.
        "key": "inventory",
        "name": "Pull the Rapid7 estate",
        # scheduled: all three of these are stages of the morning refresh, which
        # the 06:00 cron now runs end to end. It used to run the pipeline alone,
        # so inventory and reconcile were genuinely manual-only; see
        # app/jobs/morning.py and app/main.py._scheduled_run.
        "command": "python -m app.jobs.inventory",
        "why": "Assets, installed software, production tags and site membership "
               "from all 18 console sites. Everything downstream counts hosts, "
               "so this goes first.",
        "scheduled": True,
        "budget_key": "inventory",
    },
    {
        "step": 2,
        "job": "pipeline",
        "key": "pipeline",
        "name": "Collect intel and re-resolve",
        "command": "python -m app.jobs.run_all",
        "alt_command": "python -m app.jobs.run_all --skip-collect",
        "alt_when": "the 06:00 UTC run already collected - this re-resolves "
                    "against the estate you just pulled, without re-hitting "
                    "the feeds",
        "why": "collect -> enrich -> resolve -> score. Most of the time is NVD "
               "rate limiting.",
        "scheduled": True,
        "budget_key": "pipeline",
    },
    {
        "step": 3,
        "job": "reconcile",
        "key": "reconcile",
        "name": "Reconcile against the console",
        "command": "python -m app.jobs.reconcile",
        "why": "Compares our verdict for every host and CVE against Rapid7's "
               "own. Last, so both sides are current.",
        "scheduled": True,
        "budget_key": "reconcile",
    },
    # Not stages of the 06:00 morning refresh -- they ride on the FULL refresh
    # (app/jobs/morning.FULL_STAGES), after the console sweeps -- so `scheduled`
    # is False and stays honest when automatic refresh is switched back on.
    {
        "step": 4,
        "job": "eol-check",
        "key": "eol-check",
        "name": "End-of-life check",
        "command": "python -m app.jobs.eol_check",
        "why": "Which releases in the estate the vendor has stopped patching. "
               "Reads the estate, so after the sweep.",
        "scheduled": False,
        "budget_key": "eol-check",
    },
    {
        "step": 5,
        "job": "audit-absent",
        "key": "audit-absent",
        "name": "Absence audit",
        "command": "python -m app.jobs.audit_absent",
        "why": "Grades every \"Confirmed absent\" finding against the versions the "
               "vendor published. Reads the findings, so after the resolve.",
        "scheduled": False,
        "budget_key": "audit-absent",
    },
    {
        "step": 6,
        "job": "accuracy-check",
        "key": "accuracy-check",
        "name": "Accuracy check",
        "command": "python -m app.jobs.accuracy_check",
        "why": "Every KEV finding against Rapid7's own reports, and PHP host by "
               "host. Reads the findings, so last.",
        "scheduled": False,
        "budget_key": "accuracy-check",
    },
    {
        "step": 7,
        "job": "patch-tuesday",
        "key": "patch-tuesday",
        "name": "Patch Tuesday breakdown",
        "command": "python -m app.jobs.patch_tuesday",
        "why": "Microsoft's monthly releases, our hosts still missing each month's "
               "fixes and the write-up (Reports -> Patch Tuesday). Reads the "
               "re-resolved board and the Patch Tuesday sweep, so after both.",
        "scheduled": False,
        "budget_key": "patch-tuesday",
    },
)


def runbook(session: Session, now: datetime) -> list[dict]:
    """The morning sequence, with each step's real history and whether it is due."""
    out = []
    for entry in RUNBOOK:
        record = _last_run(session, entry["job"])
        started = record.started_at if record else None
        finished = record.finished_at if record else None
        age = _hours(started, now)
        budget = BUDGETS.get(entry["budget_key"], DEFAULT_BUDGET)
        out.append({
            **{k: v for k, v in entry.items() if k != "budget_key"},
            "last_run": started,
            "last_age": age_label(started, now),
            "last_status": record.status if record else "never",
            "took_seconds": round((finished - started).total_seconds())
                            if started and finished else None,
            # Never run counts as due: a step with no history is the one most
            # likely to be forgotten.
            "due": age is None or age > budget["hours"],
            "budget_hours": budget["hours"],
        })
    return out


def resource(key, name, group, what, now, *, collected_at=None, data_as_of=None,
             data_label=None, volume=None, status="ok", detail=None) -> dict:
    """One row on the page, with its staleness already decided.

    Staleness is measured on whichever age is WORSE. A resource collected this
    morning whose content is a month old is stale, and reporting it as fresh
    because the fetch succeeded is the specific lie this page exists to stop.
    """
    budget = BUDGETS.get(key, DEFAULT_BUDGET)
    ages = [
        age for age in (_hours(collected_at, now), _hours(data_as_of, now))
        if age is not None
    ]
    age = max(ages) if ages else None
    return {
        "key": key,
        "name": name,
        "group": group,
        "what": what,
        "collected_at": collected_at,
        "collected_age": age_label(collected_at, now) if collected_at else None,
        "data_as_of": data_as_of,
        "data_age": age_label(data_as_of, now) if data_as_of else None,
        "data_label": data_label,
        "age_hours": age,
        "budget_hours": budget["hours"],
        "critical": budget["critical"],
        "stale": status not in ("ok", "running") or age is None or age > budget["hours"],
        "never": age is None,
        "volume": volume,
        "status": status,
        "detail": detail,
    }


# Each host's latest scan, sorted. The GROUP BY behind it reads every one of
# ~198k software rows (~270ms) and its answer only changes when the inventory
# is replaced, so it is kept until the inventory signature moves -- the same
# signature the software register caches on (count, max id, newest scan).
_SCANS_MEMO: dict = {}


def _host_scans(session: Session) -> list:
    from app.routes.software import _inventory_signature

    sig = tuple(_inventory_signature(session))
    hit = _SCANS_MEMO.get("scans")
    if hit and hit[0] == sig:
        return hit[1]
    scans = sorted(
        value for value in session.execute(
            select(func.max(Asset.last_scanned_at)).group_by(Asset.hostname)
        ).scalars() if value is not None
    )
    _SCANS_MEMO["scans"] = (sig, scans)
    return scans


def resources(session: Session) -> list[dict]:
    now = _utcnow()
    out: list[dict] = []
    count = lambda model: session.execute(  # noqa: E731
        select(func.count()).select_from(model)
    ).scalar() or 0

    # ------------------------------------------------------------- estate
    sweep, failed_retry = _data_run(session, "inventory")
    hosts = session.execute(
        select(func.count(func.distinct(Asset.hostname)))
    ).scalar() or 0
    out.append(resource(
        "inventory", "Rapid7 estate sweep", "Estate",
        "Every asset and its software, from the UK console",
        now,
        collected_at=(sweep.finished_at or sweep.started_at) if sweep else None,
        volume=f"{hosts:,} hosts",
        status=(sweep.status if sweep else "never"),
        detail=(_retry_note(failed_retry) if sweep else
                "No sweep on record. Sweeps were not logged before this page "
                "existed, so the first run after it fills this in."),
    ))

    # The console's own scan recency, which BOUNDS how current the sweep can
    # be. Reported as the median rather than the newest: one host scanned an
    # hour ago says nothing about the other 1,370.
    scans = _host_scans(session)
    out.append(resource(
        "console_scan", "Console scan recency", "Estate",
        "When Rapid7 itself last looked at these hosts",
        now,
        data_as_of=scans[len(scans) // 2] if scans else None,
        data_label="median host",
        volume=(f"oldest {age_label(scans[0], now)}" if scans else None),
        detail="A fresh sweep of stale scans is still stale data.",
    ))

    # ----------------------------------------------------------- collection
    pipeline = _last_run(session, "pipeline")
    pipeline_at = (pipeline.finished_at or pipeline.started_at) if pipeline else None
    summary = (pipeline.summary or {}) if pipeline else {}
    out.append(resource(
        "pipeline", "Collect and re-resolve", "Collection",
        "collect, enrich, resolve, score - end to end",
        now,
        collected_at=pipeline_at,
        volume=(f"{summary['seconds']:.0f}s" if isinstance(summary.get("seconds"), (int, float))
                else None),
        status=(pipeline.status if pipeline else "never"),
        detail=(pipeline.error if pipeline and pipeline.error else None),
    ))

    # Every feed as one row - per-feed detail is already on /healthz. The age
    # shown is the OLDEST, because one dead feed is the thing worth surfacing
    # and an average would bury it under fourteen healthy ones.
    every_source = list(session.execute(select(Source)).scalars())
    feeds = [s for s in every_source if s.enabled]
    # Sources switched off for want of a key. Excluded from the health maths -
    # a feed nobody configured has not failed - but NAMED, because silently
    # dropping them out of "17 sources" and printing 16 is how a feed somebody
    # meant to enable stays forgotten.
    unconfigured = sorted(s.name for s in every_source if not s.enabled)
    # Feeds that run only when they have work are judged on failing, not age.
    on_demand = on_demand_sources()
    polled = [s.last_run_at for s in feeds if s.last_run_at and s.name not in on_demand]
    failing = sorted(s.name for s in feeds if s.last_status not in (None, "ok"))
    quiet = sorted(
        s.name for s in feeds
        if s.name not in on_demand
        and (s.last_run_at is None or (now - s.last_run_at) > STALE_AFTER)
    )
    detail = None
    if quiet:
        detail = "not polled recently: " + ", ".join(quiet[:4])
    elif failing:
        detail = "last poll failed: " + ", ".join(failing[:4])
    if unconfigured:
        note = "not configured: " + ", ".join(unconfigured[:3])
        detail = f"{detail} · {note}" if detail else note
    out.append(resource(
        "feeds", "Advisory and news feeds", "Collection",
        f"{len(feeds)} sources across {len(LANES)} lanes"
        + (f", {len(unconfigured)} awaiting a key" if unconfigured else ""),
        now,
        collected_at=min(polled) if polled else None,
        volume=f"{len(feeds) - len(quiet)}/{len(feeds)} polled recently",
        status="error" if failing else "ok",
        detail=detail,
    ))

    # --------------------------------------------------------- intelligence
    out.append(resource(
        "nvd", "CVE corpus", "Intelligence",
        "The newest CVE any feed has given us",
        now,
        data_as_of=session.execute(select(func.max(Cve.published_at))).scalar(),
        data_label="newest CVE",
        volume=f"{count(Cve):,} CVEs",
        detail="NVD publishes with a lag of its own; a quiet day is normal.",
    ))
    # Split by catalogue. Counting both under the heading "CISA KEV" would put
    # VulnCheck's wider, third-party claim behind a government confirmation's
    # name - the same false provenance the plane labels used to carry.
    by_source = dict(
        session.execute(
            select(KevEntry.source, func.count()).group_by(KevEntry.source)
        ).all()
    )
    cisa_count = by_source.get("cisa", 0)
    other = {k: v for k, v in by_source.items() if k != "cisa"}
    out.append(resource(
        "kev", "Known exploited (KEV)", "Intelligence",
        "Vulnerabilities a catalogue says are exploited in the wild",
        now,
        data_as_of=_as_datetime(
            session.execute(select(func.max(KevEntry.date_added))).scalar()),
        data_label="newest entry",
        volume=f"{cisa_count:,} CISA"
               + "".join(f" + {v:,} {k}" for k, v in sorted(other.items())),
        detail="CISA adds in batches - weeks between additions are normal, "
               "which is why this is not treated as critical."
               + (" Entries from a wider catalogue are counted separately: the "
                  "two are different claims." if other else ""),
    ))
    out.append(resource(
        "epss", "EPSS scores", "Intelligence",
        "Exploit prediction, re-scored daily",
        now,
        data_as_of=_as_datetime(
            session.execute(select(func.max(EpssScore.as_of_date))).scalar()),
        data_label="model run",
        volume=f"{count(EpssScore):,} scores",
        detail="EPSS is rebuilt every day, so this one should never lag by much.",
    ))

    # -------------------------------------------------------- what you see
    out.append(resource(
        "findings", "Resolved findings", "What you see",
        "Every (CVE, plane) the resolver reached a verdict on",
        now,
        collected_at=session.execute(select(func.max(Finding.last_seen))).scalar(),
        volume=f"{count(Finding):,} findings",
    ))

    # The queue is deleted and rebuilt by `score` on every run, so its age is
    # the pipeline's. NOT `opened_at` - that is the finding's first_seen and is
    # legitimately old on a row that has been true for a week.
    open_actions = session.execute(
        select(func.count()).select_from(Action).where(Action.state == "open")
    ).scalar() or 0
    out.append(resource(
        "queue", "Action queue", "What you see",
        "Rebuilt from scratch on every run, never edited in place",
        now,
        collected_at=pipeline_at,
        volume=f"{open_actions} open",
        status=(pipeline.status if pipeline else "never"),
        detail="Dates on the queue rows are when the finding was first seen, "
               "not when the queue was built.",
    ))

    # ------------------------------------------------------- corroboration
    for key, name, what in (
        ("reconcile", "Rapid7 comparison",
         "Our verdicts against the console's, host by host"),
        ("eol-check", "End-of-life check",
         "Releases the vendor has stopped patching"),
        ("audit-absent", "Absence audit",
         "Whether \"Confirmed absent\" survives corroboration"),
        ("accuracy-check", "Accuracy check",
         "Whether the board agrees with Rapid7; PHP host by host"),
        ("patch-tuesday", "Patch Tuesday breakdown",
         "Microsoft's monthly releases against our hosts (Reports -> Patch Tuesday)"),
    ):
        record, failed_retry = _data_run(session, key)
        out.append(resource(
            key, name, "Corroboration", what, now,
            collected_at=(record.finished_at or record.started_at) if record else None,
            status=(record.status if record else "never"),
            detail=(_retry_note(failed_retry)
                    or (record.error if record and record.error else None)),
        ))

    return out


@router.get("/api/ai-usage")
def ai_usage_summary(session: Session = Depends(get_session)) -> dict:
    """The Collection page's "AI usage" tile: OpenAI calls and
    tokens per feature, today (UTC), the last 7 days and the last 30, from the
    ledger brief_ai.post writes (app/core/ai_usage.py). Tokens only."""
    from app.core import ai_usage

    return ai_usage.summary(session)


@router.get("/api/accuracy-check")
def accuracy_check(session: Session = Depends(get_session)) -> dict:
    """The last good accuracy check (app/jobs/accuracy_check.py), as stored,
    and the latest attempt where that one failed: showing the good one alone
    read as "all well" after a check that had crashed."""
    record = session.execute(
        select(JobRun).where(JobRun.job == "accuracy-check", JobRun.status == "ok")
        .order_by(JobRun.started_at.desc()).limit(1)).scalar_one_or_none()
    latest = session.execute(
        select(JobRun).where(JobRun.job == "accuracy-check", JobRun.status != "running")
        .order_by(JobRun.started_at.desc()).limit(1)).scalar_one_or_none()
    failed = ({"status": latest.status, "error": latest.error,
               "finished_at": _iso_utc(latest.finished_at)}
              if latest is not None and latest.status != "ok" else None)
    if record is None:
        return {"ran": False, "last_attempt": failed}
    return {"ran": True, "finished_at": _iso_utc(record.finished_at), **(record.summary or {}),
            "last_attempt": failed}


def _iso_utc(value) -> str | None:
    return value.isoformat() + "Z" if value else None


def _full_stages() -> list[dict]:
    from app.jobs.morning import FULL_STAGES, SWEEPS

    vpn = {"inventory", "reconcile"} | SWEEPS
    return [{"key": key, "label": label, "vpn": key in vpn}
            for key, label, _feeds in FULL_STAGES]


@router.get("/api/freshness")
def freshness(session: Session = Depends(get_session)) -> dict:
    now = _utcnow()
    rows = resources(session)

    critical = [r for r in rows if r["critical"]]
    dated = [r for r in critical if r["age_hours"] is not None]
    # The board is as current as its stalest CRITICAL input. Taking the newest,
    # or an average, is how a dashboard reports "updated 2 minutes ago" while
    # standing on a feed that died a week ago.
    oldest = max(dated, key=lambda r: r["age_hours"]) if dated else None
    undated = [r["name"] for r in critical if r["age_hours"] is None]

    return {
        "generated_at": now,
        "as_of": (oldest["data_as_of"] or oldest["collected_at"]) if oldest else None,
        "as_of_source": oldest["name"] if oldest else None,
        "as_of_age": (oldest["data_age"] or oldest["collected_age"]) if oldest else None,
        "current": bool(critical) and all(not r["stale"] for r in critical),
        "stale_count": sum(1 for r in rows if r["stale"]),
        # Never reported is its own list: an input in both was named twice.
        "stale_critical": [r["name"] for r in critical if r["stale"] and r["age_hours"] is not None],
        "unknown_critical": undated,
        "resources": rows,
        "runbook": runbook(session, now),
        # The full refresh's steps, so the page's progress bar is drawn from
        # the job's own list rather than a copy that could drift from it.
        "full_stages": _full_stages(),
        # When the daily full refresh runs, if automatic refresh is on.
        "scheduled_hour": settings.scheduled_hour,
        "scheduled_timezone": settings.scheduled_timezone,
        "catchup_after_hours": settings.catchup_after_hours,
    }
