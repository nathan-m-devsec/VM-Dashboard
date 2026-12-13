"""The one button to press in the morning.

WHY THIS EXISTS. Getting a current board took four separate actions across two
halves of the app -- Refresh all, then Collect and re-resolve, then the checkmarx
button, then the osv button -- and nothing on screen said they had an order. Two
of them do:

  - the malware lane matches GitHub's advisories against the CHECKMARX package
    inventory, so collecting before refreshing that inventory matches today's
    advisories against yesterday's dependencies;
  - the OSV sweep reads the same cached inventory, so it has to run after it too.

Pressed by hand in the wrong order, the board looks refreshed and quietly isn't.
The order below is the whole value of this job; the stages themselves are the
same functions the individual buttons call.

A STAGE THAT FAILS DOES NOT STOP THE REST. These are independent sources behind
different credentials and network paths -- the console sweeps need the VPN, OSV
needs the internet, Checkmarx needs its OAuth client. One being down is a normal
Tuesday and must not cost you the other three. Every stage reports its own
outcome and the job returns all of them.

THE SEAM. app/vm_mount.py is meant to be the only place the two halves meet, and
this imports the VM side's refresh functions directly. That is a deliberate
exception, made for the same reason app/routes/software.py reads vm/cache
directly: the alternative is this process making HTTP requests to itself through
its own mount, which deadlocks on a single worker and is harder to read than the
import. The import is lazy and inside the function, so nothing here loads the VM
half at module scope.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from app.db import init_db, session_scope
from app.models import JobRun

log = logging.getLogger(__name__)

JOB_NAME = "morning"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)

# (key, label, what it feeds) in dependency order. The order is the contract --
# see the module docstring for which pairs actually depend on each other.
STAGES = (
    # 1-2: pull the vendor caches. Independent of each other, and of everything
    # below in the sense that a failure here leaves yesterday's cache in place
    # rather than an empty one. (There is no Rapid7 cloud pull here: the
    # estate sweep below writes the same asset records from the console.)
    ("ninja", "NinjaOne patches", "the patching view"),
    ("freshservice", "Freshservice assets", "asset reconciliation"),
    # Cloud Ops' server patch state: Coverage, Patching -> Servers,
    # the host drawer. Then the day's CVE lookups for Patch Tuesday's zero-days
    # and the tracked events (app/core/server_patch.py).
    ("manageengine", "ManageEngine servers", "server patch state: Coverage, Patching, the host drawer"),
    # Which machines have a CrowdStrike sensor: Coverage. A
    # machine without the API client's credentials says so and carries on.
    ("crowdstrike", "CrowdStrike sensors", "sensor coverage on the Coverage page"),
    # 3: load the estate into this app's database, and write the VM pages'
    # Rapid7 asset records. After NinjaOne, whose roster scopes them to UK/IE.
    ("inventory", "Rapid7 estate sweep", "host counts, coverage, the software register, the estate pages"),
    # 4: the dependency inventory, before the two things that read it.
    ("checkmarx", "Checkmarx packages", "the dependency inventory the two stages below read"),
    # 5: collect and resolve. The malicious-package lane matches GitHub's malware
    # advisories against the Checkmarx cache, so running before stage 4 would
    # match today's advisories against yesterday's dependencies.
    ("pipeline", "Collect and re-resolve", "the board, including the malicious-package lane"),
    # 6: sweeps the same cache, so also after stage 4.
    ("osv", "Malicious version sweep", "Software -> Malicious versions"),
    # 7: last, because it compares what every stage above produced.
    ("reconcile", "Reconcile against the console", "the plane reconciliation view"),
)


# The FULL refresh (the Freshness page's one big button): the morning
# stages, then the four console sweeps, then the two corroboration checks. A
# daily routine is "the refresh and then the sweeps"; this is that, as one job
# on the server, so closing the tab or the
# laptop lid does not leave it half done.
#
# The sweeps come after the morning stages, never inside them: they and the
# pipeline share the heavy-job lock (app/core/heavyjob.py) because a sweep run
# alongside the NVD pull loses its console read. Run in sequence there is no
# contention to lose to.
SWEEP_STAGES = (
    ("aged", "Old vulns sweep", "Sweeps -> Old vulns"),
    ("pt", "Patch Tuesday sweep", "Sweeps -> Patch Tuesday"),
    ("fresh", "New vulns sweep", "Sweeps -> New vulns"),
    # Last of the four: it resolves the union of what the three above found.
    ("solutions", "Fix resolution", "the Solutions toggles on all three sweeps"),
)
# Seconds each, and both read what the stages above produced -- the EOL check
# reads the estate, the absence audit reads the resolved findings.
CHECK_STAGES = (
    ("eol-check", "End-of-life check", "the Wall's end-of-life tile"),
    ("audit-absent", "Absence audit", "how far a \"Confirmed absent\" verdict can be trusted"),
    # Last: it compares the resolved board with Rapid7 and walks PHP host by
    # host (app/jobs/accuracy_check.py), so a regression shows next morning.
    ("accuracy-check", "Accuracy check", "whether the board agrees with Rapid7; PHP host by host"),
)
# After everything: it reads the re-resolved board and today's Patch Tuesday
# sweep (app/core/patch_tuesday.py), and records the day's patch progress.
PATCH_TUESDAY_STAGE = ("patch-tuesday", "Patch Tuesday breakdown", "Reports -> Patch Tuesday")
# The pipeline resolves the board BEFORE reconcile and the sweeps refresh what
# Rapid7 says, so it decides with yesterday's reports - and after a weekend
# with none: Rapid7's are only used up to 72 hours old (scanner_reports), and
# on a Monday morning they can be just past that. Every finding Rapid7 decides
# would then fall back to "version unknown" until the board was re-resolved
# by hand. So it is resolved again once both are current: after the EOL check,
# whose end-of-life dates it reads, and before the absence audit, which reads
# what it resolved.
RERESOLVE_STAGE = ("re-resolve", "Re-resolve with today's Rapid7",
                   "Rapid7-decided verdicts, the queue, the absence audit")
FULL_STAGES = (STAGES + SWEEP_STAGES + (CHECK_STAGES[0], RERESOLVE_STAGE) + CHECK_STAGES[1:]
               + (PATCH_TUESDAY_STAGE,))
FULL_JOB_NAME = "full"


def _vm_refresh(key: str) -> dict:
    """Run one VM-side refresh by its own job function, locks and all."""
    import server  # noqa: E402 - vm/ is on sys.path via app.vm_mount

    fn = {
        "ninja": server._refresh_ninja,
        "freshservice": server._refresh_freshservice,
        "manageengine": server._refresh_manageengine,
        "crowdstrike": server._refresh_crowdstrike,
        "checkmarx": server._refresh_checkmarx,
        "osv": server._refresh_osv,
    }[key]
    # The same advisory lock the endpoint takes, so pressing this while an
    # individual button is already running reports it rather than duplicating
    # the vendor pull.
    import cache  # noqa: E402

    with cache.refresh_lock(key) as acquired:
        if not acquired:
            return {"skipped": "already refreshing"}
        return fn()


def _pipeline_ran(results: dict) -> dict:
    """run_all catches a failing stage and carries on, so its result can hold
    {"error": ...} for collect or resolve and still come back. This stage
    would report "done" over a resolve that had raised; raised here, it is a
    failed stage."""
    failed = [f"{name}: {out['error']}" for name, out in (results or {}).items()
              if isinstance(out, dict) and out.get("error")]
    if failed:
        raise RuntimeError("; ".join(failed)[:300])
    return results or {}


def _pipeline() -> dict:
    from app.jobs.run_all import run_all

    return _pipeline_ran(run_all(trigger="morning"))


def _re_resolve() -> dict:
    """The pipeline without the collect: Rapid7's reports are current now."""
    from app.jobs.run_all import run_all

    return _pipeline_ran(run_all(skip_collect=True, trigger="morning"))


def _inventory(trigger: str = "morning") -> dict:
    """Under the heavy-job lock, as the command-line sweep always was. From the
    dashboard it ran without it, so two of them (a double-clicked full
    refresh) wrote the estate into the database at once and both stuck. The
    one-at-a-time guard (app/core/runguard.py) now stops that at the door; this
    stops a console sweep started from the Sweeps page overlapping it too."""
    from app.core.heavyjob import heavy_job, holder
    from app.jobs.inventory import run_and_store

    with heavy_job("inventory") as got:
        if not got:
            return {"skipped": f"waiting on {holder() or 'another heavy job'}"}
        with session_scope() as session:
            return run_and_store(session, trigger=trigger) or {}


def _reconcile() -> dict:
    """Under the heavy-job lock, for the same reason as _inventory."""
    from app.core.heavyjob import heavy_job, holder
    from app.jobs.reconcile import run_and_store

    with heavy_job("reconcile") as got:
        if not got:
            return {"skipped": f"waiting on {holder() or 'another heavy job'}"}
        with session_scope() as session:
            return run_and_store(session, collect_first=True, trigger="morning") or {}


def _vm_sweep(key: str) -> dict:
    """One console sweep, under the same two locks its button takes: the
    per-source lock (no duplicate pull) and the shared heavy-job lock (never
    alongside a pipeline or another sweep). Refused, not waited for."""
    import cache  # noqa: E402 - vm/ is on sys.path via app.vm_mount
    import server  # noqa: E402

    fn = {
        "aged": server._refresh_aged_vulns,
        "pt": server._refresh_pt_findings,
        "fresh": server._refresh_fresh_findings,
        "solutions": server._refresh_solutions,
    }[key]
    with cache.refresh_lock(key) as acquired:
        if not acquired:
            return {"skipped": "already refreshing"}
        with server._heavy_job(f"sweep:{key}") as free:
            if not free:
                return {"skipped": f"waiting on {server._heavy_holder() or 'another heavy job'}"}
            return fn()


def _check(module: str) -> dict:
    """The EOL check or the absence audit. Both record their own JobRun and
    catch their own failure, returning it as {"error": ...} -- raised here so
    the stage is reported as failed rather than quietly counted as done."""
    import importlib

    run_and_store = importlib.import_module(f"app.jobs.{module}").run_and_store
    with session_scope() as session:
        out = run_and_store(session, trigger="morning") or {}
    if "error" in out:
        raise RuntimeError(out["error"])
    return out


def _patch_tuesday() -> dict:
    from app.core.patch_tuesday import run_and_store

    with session_scope() as session:
        out = run_and_store(session, trigger="morning") or {}
    if "error" in out:
        raise RuntimeError(out["error"])
    return out


def _manageengine() -> dict:
    """The ManageEngine pull, then the day's CVE lookups against it. A failed
    lookup is a warning on a stage whose pull worked, not a failed stage."""
    out = _vm_refresh("manageengine")
    if out.get("skipped"):
        return out
    from app.core import server_patch

    try:
        with session_scope() as session:
            looked = server_patch.refresh_watch(session)
        out["cves_checked"] = looked.get("looked_up", 0)
        if looked.get("problem"):
            out["warning"] = f"CVE lookups stopped: {looked['problem']}"[:300]
    except Exception as exc:  # noqa: BLE001 - the pull itself is stored
        log.exception("manageengine: CVE lookups failed")
        out["warning"] = f"CVE lookups failed: {type(exc).__name__}"
    return out


def _crowdstrike() -> dict:
    """The CrowdStrike pull. Not set up is not a failure: a server whose
    credentials have not been added yet should not turn every refresh amber
    for a source it was never given (the Coverage page says not connected)."""
    import crowdstrike  # noqa: E402 - vm/ is on sys.path via app.vm_mount

    if not crowdstrike.available():
        return {"not_set_up": True}
    return _vm_refresh("crowdstrike")


# The stages this app owns, as opposed to the VM half's refresh functions.
APP_STAGES = {"pipeline": _pipeline, "re-resolve": _re_resolve,
              "inventory": _inventory, "reconcile": _reconcile,
              "eol-check": lambda: _check("eol_check"),
              "audit-absent": lambda: _check("audit_absent"),
              "accuracy-check": lambda: _check("accuracy_check"),
              "patch-tuesday": lambda: _patch_tuesday(),
              "manageengine": _manageengine,
              "crowdstrike": _crowdstrike}
SWEEPS = {key for key, _label, _feeds in SWEEP_STAGES}

# What each stage reports that is worth keeping in the run's summary.
DETAIL_KEYS = ("count", "packages", "projects", "malicious_versions", "versions_checked",
               "unevaluated", "devices", "items", "vulns", "scanned", "resolved_vids",
               "unique_rollups", "releases_seen", "needs_review", "unmanaged")


def _n(value) -> str:
    return f"{value:,}" if isinstance(value, (int, float)) else "?"


def said(key: str, out: dict) -> str | None:
    """What a stage got, in a few words, for the page's live view: "759
    patches · 513 devices" rather than a dict. None when there is nothing
    worth saying -- the page then just says done."""
    try:
        if out.get("skipped"):
            return f"skipped: {out['skipped']}"
        if key == "freshservice":
            return f"{_n(out.get('count'))} assets"
        if key == "ninja":
            return f"{_n(out.get('count'))} patches · {_n(out.get('devices'))} devices"
        if key == "manageengine":
            return f"{_n(out.get('devices'))} servers · {_n(out.get('count'))} missing patches"
        if key == "crowdstrike":
            if out.get("not_set_up"):
                return "not set up on this machine"
            words = f"{_n(out.get('count'))} hosts with a sensor"
            if out.get("unmanaged") is not None:
                words += f" · {_n(out['unmanaged'])} found without one"
            if out.get("reports") is not None:
                words += f" · {_n(out['reports'])} intel reports"
            return words
        if key == "inventory":
            words = (f"{_n(out.get('hosts_stored'))} hosts · "
                     f"{_n(out.get('software_rows'))} software rows")
            exposure = out.get("exposure_cache") or {}
            if exposure.get("error"):
                return words + " · estate pages not updated"
            if exposure.get("count") is not None:
                return words + f" · {_n(exposure['count'])} assets"
            return words
        if key == "checkmarx":
            return f"{_n(out.get('packages'))} packages · {_n(out.get('projects'))} projects"
        if key in ("pipeline", "re-resolve"):
            collect = out.get("collect") or {}
            resolve = out.get("resolve") or {}
            score = out.get("score") or {}
            bits = []
            if collect:
                ok, total = collect.get("ok"), collect.get("sources")
                of = f" of {_n(total)}" if isinstance(total, int) and isinstance(ok, int) and total > ok else ""
                bits.append(f"{_n(collect.get('items_new'))} new items from "
                            f"{_n(ok)}{of} feeds")
            if resolve.get("findings") is not None:
                bits.append(f"{_n(resolve['findings'])} findings")
            if score.get("queue") is not None:
                bits.append(f"{_n(score['queue'])} in the queue")
            return " · ".join(bits) or None
        if key == "osv":
            return (f"{_n(out.get('malicious_versions'))} malicious of "
                    f"{_n(out.get('versions_checked'))} versions")
        if key == "reconcile":
            return (f"{out.get('agreement_pct', '?')}% agreement · "
                    f"{_n(out.get('host_cve_pairs_compared'))} pairs compared")
        if key in ("aged", "pt", "fresh"):
            return f"{_n(out.get('vulns'))} vulns · {_n(out.get('scanned'))} assets"
        if key == "solutions":
            return f"{_n(out.get('resolved_vids'))} checks → {_n(out.get('unique_rollups'))} fixes"
        if key == "eol-check":
            # Distinct hosts on a dead OS or a dead runtime; older runs had only the OS count.
            n = out.get("hosts_unpatchable", out.get("hosts_on_unsupported_releases"))
            return f"{_n(n)} hosts on unsupported releases"
        if key == "audit-absent":
            return (f"{_n(out.get('needs_review'))} to review · "
                    f"{out.get('corroborated_pct', '?')}% corroborated")
        if key == "patch-tuesday":
            ai = out.get("ai") or {}
            bits = [f"{_n(out.get('months'))} months", f"{len(out.get('read') or [])} re-read from Microsoft"]
            if ai.get("written"):
                bits.append(f"{_n(ai['written'])} write-up(s)")
            return " · ".join(bits)
        if key == "accuracy-check":
            php = (out.get("php") or {}).get("contradictions") or []
            return ((f"PHP: {len(php)} contradiction(s) · " if php else "")
                    + f"{_n(out.get('needs_review'))} to review · "
                    f"{out.get('agreement_pct', '?')}% agree with Rapid7")
    except Exception:           # a summary line must never fail a stage
        return None
    return None


def warning(key: str, out: dict) -> str | None:
    """What a stage that finished wants read before its numbers are trusted.
    Any of these makes the run "degraded", not "ok": a refresh in which 12 of
    17 feeds failed, or after which the board no longer agrees with Rapid7, is
    not a clean one, and the Freshness page and /healthz said it was."""
    try:
        if out.get("warning"):
            return str(out["warning"])[:300]
        if key in ("pipeline", "re-resolve"):
            from app.jobs.run_all import _degradations

            return "; ".join(_degradations(out)) or None
        if key == "patch-tuesday" and out.get("problems"):
            return "; ".join(out["problems"])[:300]
        if key == "accuracy-check" and out.get("attention") not in (None, "green"):
            reasons = out.get("attention_reasons") or []
            return (f"accuracy check {out['attention']}"
                    + (f": {'; '.join(reasons[:3])}" if reasons else ""))[:300]
    except Exception:           # a warning must never fail a stage
        return None
    return None


def _progress(run_id: int, index: int, total: int, key: str, label: str,
              done: list[dict]) -> None:
    """Which stage is in flight, and what the finished ones got, on the job's
    own row, for the page's live view. The VM stages write no JobRun of their
    own, so without this the page could only say "running" for most of a
    forty-minute job."""
    with session_scope() as session:
        record = session.get(JobRun, run_id)
        if record is not None:
            record.summary = {"progress": {"index": index, "total": total,
                                           "stage": key, "label": label,
                                           "stage_started_at": _utcnow().isoformat()},
                              "done": list(done)}


def run_morning(trigger: str = "morning") -> dict:
    """Every morning stage, in dependency order. Returns one result per stage."""
    return _run_stages(JOB_NAME, STAGES, trigger)


def run_full(trigger: str = "dashboard") -> dict:
    """The morning stages, then the console sweeps, then the checks."""
    return _run_stages(FULL_JOB_NAME, FULL_STAGES, trigger)


STAGE_JOB_NAME = "stage"


def run_stage(key: str, trigger: str = "dashboard") -> dict:
    """ONE step of the full refresh, run the same way the full refresh runs it
    -- same locks, same recording -- so the Freshness page can start any step
    from its tile and draw it on the same track: clicking the Aged vulns
    sweep box starts it and fills that bit of the progress bar."""
    stage = next(s for s in FULL_STAGES if s[0] == key)
    return _run_stages(STAGE_JOB_NAME, (stage,), trigger)


def _retention(trigger: str) -> None:
    """Old EPSS days, year-old news and ledgers, dead drawer caches
    (app/jobs/retention.py). After the day's backup, so what it deletes was
    copied minutes earlier; before the stages, so they read smaller tables.
    Housekeeping, not a stage: it records its own JobRun and never fails the
    refresh."""
    try:
        from app.jobs.retention import run_and_store

        with session_scope() as session:
            run_and_store(session, trigger=trigger)
    except Exception:
        log.exception("retention failed; the refresh carries on")


def _run_stages(job: str, stages: tuple, trigger: str) -> dict:
    """Run `stages` in order as one job. Returns one result per stage.

    A JobRun row is written BEFORE the first stage, because this takes several
    minutes and the Freshness page reads that row to show what is in flight. A
    job that only recorded itself on completion would look like nothing was
    happening for the whole run, and a server restart mid-run would leave no
    trace that it had ever started.
    """
    init_db()
    # The day's first refresh copies the database first -- the scheduled and
    # catch-up runs come through here, not through the dashboard's launcher.
    from app.core.dbbackup import daily_snapshot

    daily_snapshot()
    started = time.time()
    results = []

    with session_scope() as session:
        record = JobRun(job=job, trigger=trigger,
                        started_at=_utcnow(), status="running")
        session.add(record)
        session.flush()
        run_id = record.id

    if job == FULL_JOB_NAME:
        _retention(trigger)

    for index, (key, label, feeds) in enumerate(stages, start=1):
        t0 = time.time()
        _progress(run_id, index, len(stages), key, label, results)
        try:
            runner = APP_STAGES.get(key)
            out = (runner() if runner
                   else _vm_sweep(key) if key in SWEEPS
                   else _vm_refresh(key))
            ok = "skipped" not in out
            results.append({"stage": key, "label": label, "feeds": feeds,
                            "ok": ok, "skipped": out.get("skipped"),
                            "warning": warning(key, out),
                            "elapsed_s": round(time.time() - t0, 1),
                            "finished_at": _utcnow().isoformat(),
                            "said": said(key, out),
                            "detail": {k: v for k, v in out.items() if k in DETAIL_KEYS}})
            log.info("%s: %s done in %.1fs", job, key, time.time() - t0)
        except Exception as exc:
            # Logged with the traceback, returned without it: the page shows the
            # reason, the log keeps the detail.
            log.exception("%s: %s failed", job, key)
            results.append({"stage": key, "label": label, "feeds": feeds,
                            "ok": False, "error": f"{type(exc).__name__}: {exc}"[:300],
                            "finished_at": _utcnow().isoformat(),
                            "elapsed_s": round(time.time() - t0, 1)})

    failed = [r["stage"] for r in results if not r["ok"] and not r.get("skipped")]
    skipped = [r["stage"] for r in results if r.get("skipped")]
    warned = [f"{r['stage']}: {r['warning']}" for r in results if r.get("warning")]

    with session_scope() as session:
        record = session.get(JobRun, run_id)
        if record is not None:
            record.finished_at = _utcnow()
            # Three outcomes, same vocabulary the pipeline uses: a stage that was
            # already running elsewhere is "degraded", not an error -- the work
            # happened, just not here.
            record.status = ("error" if failed
                             else "degraded" if skipped or warned else "ok")
            record.summary = {r["stage"]: r for r in results}
            record.error = "; ".join(
                ([f"stages failed: {', '.join(failed)}"] if failed else [])
                + ([f"already running: {', '.join(skipped)}"] if skipped else [])
                + warned)[:1000] or None

    return {
        "trigger": trigger,
        "stages": results,
        "ok": not failed,
        "failed": failed,
        "warnings": warned,
        "elapsed_s": round(time.time() - started, 1),
    }


# What the daily schedule runs (app/main.py) and what /healthz and the
# catch-up judge currency by: the full refresh.
SCHEDULED_JOB_NAME = FULL_JOB_NAME


def run_full_if_due(trigger: str = "catchup") -> dict | None:
    """Run the full refresh only if a scheduled one has been missed.

    Keyed on the full refresh's own runs, for the reason run_morning_if_due
    gives: a step started on its own, or a morning-only run, must not convince
    the scheduler that the sweeps and checks are current too."""
    from app.jobs.run_all import catchup_due

    due, why = catchup_due(SCHEDULED_JOB_NAME)
    if not due:
        log.info("full refresh catch-up not needed: %s", why)
        return None
    log.info("full refresh catch-up starting: %s", why)
    return run_full(trigger=trigger)


def run_morning_if_due(trigger: str = "catchup") -> dict | None:
    """Run only if a scheduled morning refresh has been missed.

    Reuses run_all's catch-up machinery, which is already parameterised by job
    name -- the question "has this job run recently enough" is the same one
    whichever job is asking. Keyed on THIS job rather than on the pipeline:
    pointing it at the pipeline would let a successful bare pipeline run
    (someone pressing the pipeline button) convince the scheduler that the
    inventory and the OSV sweep were current too, which is the exact confusion
    this job exists to remove.
    """
    from app.jobs.run_all import catchup_due

    due, why = catchup_due(JOB_NAME)
    if not due:
        log.info("morning catch-up not needed: %s", why)
        return None
    log.info("morning catch-up starting: %s", why)
    return run_morning(trigger=trigger)
