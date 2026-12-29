"""Exposure Dashboard - FastAPI host.

Two dashboards, one process, one port:

  /       Exposure Wall      - threat intelligence (this app)
  /vm/    VM Dashboard       - patch + exposure management (Flask, see vm/)

Port 8020. 8000 and 8010 belong to the two originals, which may still be running
on this machine; do not bind either.

Scope is UK only on both halves.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import secrets
from pathlib import Path
from urllib.parse import parse_qs

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import HOME_DEMO, settings
from app.core.bodylimit import BodyLimit
from app.core.identity import (current_user, person_from_headers, reset_request_user,
                               set_request_user)
from app.db import get_session, init_db
from app.routes import (accents, ai, articles, brief, chat, fixes, freshness, funnel, health, insights, intake, intel, jobs,
                        reconcile, report,
                        patch_tuesday, raising, software, threats, toolkit, tracked, transfer, vendors, wall)
from app.vm_mount import MOUNT_PATH as VM_MOUNT_PATH

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("exposurewall")


def _escape_log_line_breaks() -> None:
    """vm/logsafe.py for the whole process, even when the VM half fails to
    mount (it installs it too; installing twice is safe), so log lines cannot
    be forged."""
    import importlib.util

    from app.vm_mount import VM_DIR

    spec = importlib.util.spec_from_file_location("logsafe", VM_DIR / "logsafe.py")
    if spec and spec.loader:
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.install()


_escape_log_line_breaks()

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(HERE / "templates"))

scheduler = BackgroundScheduler(timezone="UTC")

# The job the daily cron runs, named once. health.py and the runbook tests read
# the same constant, so the scheduler cannot end up deciding on one job while
# the rest of the app reports on another.
from app.jobs.morning import SCHEDULED_JOB_NAME as SCHEDULED_JOB  # noqa: E402


def _scheduled_run() -> None:
    """The daily FULL refresh, all 16 steps -- the same job as the Collection
    page's "Run full refresh", so the page draws it live for anyone watching.

    NOT run_all, WHICH IS ONE STAGE OF THE MORNING REFRESH. The pipeline alone
    refreshes intel against a Checkmarx inventory nothing has told it to
    update, and never runs the OSV sweep at all -- so it would produce a board
    whose malicious-package lane matches today's advisories against whatever
    dependencies happen to be cached, and whose Malicious versions view only
    moves when somebody presses a button by hand.

    See app/jobs/morning.py for the stage order and why it matters.
    """
    from app.core import runguard
    from app.jobs.morning import run_full

    # The same one-at-a-time slot the buttons take: 07:00 must not start a
    # second refresh beside one somebody pressed at 06:59.
    if not runguard.claim("full"):
        log.warning("scheduled full refresh skipped: %s is already running",
                    runguard.current())
        return
    try:
        log.info("scheduled full refresh starting")
        run_full(trigger="scheduled")
    finally:
        runguard.release()


def _catchup_run() -> None:
    """Run on startup IF a scheduled run was missed.

    A fixed daily cron assumes the machine is awake at that hour. On a laptop
    shut overnight it fires never - APScheduler does not replay missed jobs, it
    waits for the next occurrence, which is also missed. So the app asks on
    startup whether it owes a run, and only then collects.

    Deliberately not "collect on every launch": restarting the app twice in a
    morning should not re-hit every feed.
    """
    from app.core import runguard
    from app.jobs.morning import run_full_if_due

    if not runguard.claim("full"):
        return                      # something is already running; ask again later
    try:
        run_full_if_due(trigger="catchup")
    except Exception:  # a failed catch-up must never stop the app serving
        log.exception("catch-up run failed")
    finally:
        runguard.release()


def _abandon_orphaned_runs() -> None:
    """Close the job_run rows a previous server process left "running".

    Dashboard and scheduled jobs run as threads inside this process, so at
    start-up none of them can still be running: any such row belongs to a
    process that is gone (a restart, a crash, an update closing it).
    Left alone it would block every button for up to STALE_RUN_HOURS and show
    a run "in progress" that would never move.

    Only ever called by the one server holding the data folder's server lock
    (app/core/instance.py): a second copy started beside a running server must
    not close that server's live runs.

    Command-line runs are left alone: they record trigger "manual", run in their
    own process, and may well still be going.
    """
    from app.db import session_scope
    from app.models import JobRun

    try:
        with session_scope() as session:
            rows = session.query(JobRun).filter(
                JobRun.status == "running",
                JobRun.trigger.in_(("dashboard", "scheduled", "catchup", "morning")),
            ).all()
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            for row in rows:
                row.status = "error"
                row.finished_at = now
                row.error = "abandoned: the server stopped while this was running"
            if rows:
                log.warning("closed %d run(s) left running by a previous server process",
                            len(rows))
    except Exception:            # bookkeeping must never stop the app starting
        log.exception("could not close orphaned runs")


def _warn_about_server_settings() -> None:
    """Say at start-up, in the log infra will read, when the server is missing
    a setting -- and refuse to start when it would answer nobody.

    With EW_ACCESS_IDENTITY on, every request must carry a verified Access
    token (the middleware above), and without the team domain and AUD none can
    be verified: the server would refuse everyone. Refusing to start says so
    plainly, where a running server would only say 401."""
    from app.core.identity import verification_configured

    if settings.access_identity and not verification_configured():
        raise RuntimeError("EW_ACCESS_IDENTITY is on but EW_ACCESS_TEAM_DOMAIN / EW_ACCESS_AUD "
                           "are not both set: no request could be verified. Set both "
                           "(docs/DEPLOY.md), or turn EW_ACCESS_IDENTITY off on a laptop.")
    if settings.access_identity and (settings.operator or "").strip():
        log.warning("EW_OPERATOR is set on a server with EW_ACCESS_IDENTITY on; it names "
                    "nobody here and is ignored for requests")
    if settings.access_identity and allowed_hosts() is None:
        log.info("EW_ALLOWED_HOSTS is empty: any address is answered; Cloudflare Access "
                 "is the gate")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    _warn_about_server_settings()
    if HOME_DEMO and VM_MOUNTED:
        from seed.mock_assets import seed_home_inventory

        seed_home_inventory()
    if settings.warm_caches:
        from app.core import warmup

        warmup.start()
    if settings.close_orphaned_runs:
        from app.core import instance

        if instance.claim():
            _abandon_orphaned_runs()
        else:
            # A second copy (a double-clicked shortcut): its port bind will
            # fail in a moment, and the first server's runs are live.
            log.warning("another dashboard server is already running on this data; "
                        "leaving its runs alone")
    if not settings.auto_refresh:
        # Nothing scheduled at all -- the catch-ups included, since starting a
        # refresh on boot is exactly what this switch exists to stop.
        log.warning("Automatic refresh is OFF (EW_AUTO_REFRESH=false): no %02d:00 %s "
                    "run, no catch-up. Refreshes run only when started by hand.",
                    settings.scheduled_hour, settings.scheduled_timezone)
        log.info("Exposure Wall ready on port %s", settings.port)
        yield
        return

    scheduler.add_job(
        _scheduled_run,
        CronTrigger(hour=settings.scheduled_hour, minute=0,
                    timezone=settings.scheduled_timezone),
        # Named from the job it runs, and taken from that module rather than
        # retyped: an id of "pipeline" on a job that runs eight stages is the
        # kind of thing somebody reads at 2am and believes.
        id=SCHEDULED_JOB,
        replace_existing=True,
        max_instances=1,
        coalesce=True,          # one run after downtime, not one per missed day
        misfire_grace_time=3600,
    )

    # Startup catch-up, a minute in so the app is already serving. Whether it
    # actually collects is decided by run_if_due, not by starting.
    scheduler.add_job(
        _catchup_run,
        "date",
        run_date=datetime.now(timezone.utc) + timedelta(seconds=60),
        id="catchup",
        replace_existing=True,
        max_instances=1,
        # See catchup-poll below: a one-second grace is the wrong policy for a
        # job whose entire purpose is to run late.
        misfire_grace_time=None,
    )

    # ...and again periodically, because startup is not the only way to miss a
    # run. The cron above only fires while this process is awake: a laptop shut
    # over a weekend sails past 06:00 UTC twice, and misfire_grace_time only
    # covers an hour of that. The startup catch-up would fix it -- if the app
    # were restarted, which it is not when the machine merely sleeps and wakes.
    # Observed exactly that: the server stayed up from Friday to Monday and the
    # board was 67 hours stale with the scheduler reporting nothing wrong.
    #
    # This asks the same question the startup catch-up asks, on a timer, so a
    # machine coming back from sleep notices within the half hour. It cannot
    # over-collect: run_if_due is the guard, and it declines unless
    # catchup_after_hours have actually passed.
    #
    # misfire_grace_time=None IS THE WHOLE THING. APScheduler defaults it to ONE
    # SECOND, and a job that fires later than its grace window is SKIPPED, not
    # run. So while the machine slept this poll's fire times passed unfired, and
    # on wake every one of them was more than a second late and discarded --
    # the job written to survive a sleep was defeated by exactly that.
    #
    # Observed twice now. The second time: the server stayed up from Friday
    # 15:06 to Monday 07:24, the board was 66 hours stale, and no catch-up was
    # even attempted. None means "run it however late it is", which is right
    # here because lateness is the trigger, not a problem: run_morning_if_due is
    # itself the guard and declines inside the window, so a late run is either
    # needed or a no-op.
    scheduler.add_job(
        _catchup_run,
        "interval",
        minutes=30,
        id="catchup-poll",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=None,
    )
    scheduler.start()
    log.info("Exposure Wall ready on port %s", settings.port)
    try:
        yield
    finally:
        scheduler.shutdown(wait=False)


app = FastAPI(
    title="Exposure Wall",
    description=(
        "Inventory-driven threat intelligence for the organisation. Advisory only: "
        "nothing here remediates, tickets or notifies."
    ),
    version="0.1.0",
    lifespan=lifespan,
    # Audit #9: the interactive docs and the schema behind them are a map of every
    # route, the write ones included -- for whoever can reach the port. Off unless
    # EW_API_DOCS=true (useful locally while building).
    docs_url="/docs" if settings.api_docs else None,
    redoc_url="/redoc" if settings.api_docs else None,
    openapi_url="/openapi.json" if settings.api_docs else None,
)


def csp_policy(nonce: str) -> str:
    """Audit #10. Scripts only from this origin or carrying this response's nonce;
    no inline event handlers, no eval, no plugins, no framing, no <base> games.

    Styles keep 'unsafe-inline': style= attributes are everywhere in the markup
    and the JS-built rows, and injected CSS is a far smaller risk than injected
    script. NO nonce on style-src on purpose -- a nonce there makes browsers
    ignore 'unsafe-inline', which would strip every style= attribute.
    Fonts are served from /static/fonts (no third-party host on any page); the favicon is a data: URI.
    """
    return "; ".join((
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        "style-src 'self' 'unsafe-inline'",
        "font-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))

# ---------------------------------------------------------------- compression
#
# The VM half has always gzipped its JSON; this half never did, so the Software
# register went out as 1.78 MB of raw JSON while a sweep 25x its size went out
# compressed. Same 1 KB floor the VM side uses -- below that the headers cost
# more than they save.
#
# Wraps the /vmapi mount too, which is safe: Starlette's GZipMiddleware passes a
# response through untouched when it already carries Content-Encoding, so the
# VM half's own compression is not done twice.
app.add_middleware(GZipMiddleware, minimum_size=1024)


# ---------------------------------------------------------------- CSRF

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

# This machine's own names, always answered on (the Docker healthcheck, a
# browser on the laptop).
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Answered without a verified Cloudflare Access identity: the container's own
# healthcheck, which comes from inside the VM and carries no token.
UNAUTHENTICATED_PATHS = frozenset({"/healthz"})


def allowed_hosts() -> frozenset[str] | None:
    """The names this dashboard answers on, or None for any name.

    None only on the server (EW_ACCESS_IDENTITY on) with EW_ALLOWED_HOSTS left
    empty: there Cloudflare Access is the gate, and the deployment was promised
    no new setting. On a laptop the loopback names are always the
    list, whatever is configured."""
    extra = {h.strip().lower().rstrip(".") for h in settings.allowed_hosts.split(",")}
    extra = {h for h in extra if h}
    if settings.access_identity and not extra:
        return None
    return LOOPBACK_HOSTS | extra


@app.middleware("http")
async def csrf_and_security_headers(request: Request, call_next):
    """Refuse requests addressed to a name we do not answer on, and (behind
    Cloudflare Access) requests nobody signed in to; then require
    X-Requested-With on anything that changes state.

    THE HOST CHECK. DNS rebinding: a web
    page on attacker.example has its name re-pointed at 127.0.0.1 after it
    loads, so the browser treats this dashboard, open on the same laptop, as
    part of that page's own site -- it can read every response and set
    X-Requested-With, which defeats the guard below. What it cannot change is
    the Host the browser sends, which is still attacker.example. So only the
    names in allowed_hosts() are answered. Covers the /vmapi mount too. The
    refusal does not repeat the address back; the log records it.

    FAIL CLOSED BEHIND ACCESS. With EW_ACCESS_IDENTITY on, a request
    without a verified Access token is refused, not served as "unidentified":
    on the server Access is the only gate, so anything reaching the port some
    other way (a process on the VM, a misrouted tunnel, a published port) must
    get nothing. The token is verified off the event loop, because fetching
    Cloudflare's keys blocks, and a slow fetch must not freeze every page.

    THE SAME GUARD THE VM HALF HAS HAD ALL ALONG, and the point is the symmetry:
    /vmapi rejected an unheadered POST while this side accepted one, so the two
    halves of one dashboard disagreed about whether a cross-site request could
    act. That inconsistency is worse than either policy, because a reader who
    checks one half concludes the other is covered.

    Why a header and not a token: a browser will not attach a custom header to a
    cross-site form, image or navigation, and a cross-site fetch that tried
    would need a CORS preflight this app never answers. So its presence is proof
    the request came from a page we served -- no tokens, no session store, no
    extra dependency.

    THIS IS NOT AUTHENTICATION. It stops another site acting through a logged-in
    browser; it does nothing about anyone who can reach the port. The app binds
    127.0.0.1 and expects an authenticating proxy in front of it -- see the
    deployment notes -- and this guard does not change that.

    The mount at /vmapi is skipped: it runs the identical check itself, and
    double-rejecting would hide which half refused.
    """
    hosts = allowed_hosts()
    host = (request.url.hostname or "").lower().rstrip(".")
    if hosts is not None and host not in hosts:
        log.warning("refused a request addressed to %r: not in EW_ALLOWED_HOSTS", host)
        return JSONResponse(
            status_code=400,
            content={"detail": "This dashboard does not answer on this address. If it "
                               "should, add the address to EW_ALLOWED_HOSTS (docs/DEPLOY.md)."},
        )

    if (request.method not in SAFE_METHODS
            and not request.url.path.startswith(VM_MOUNT_PATH)
            and request.headers.get("X-Requested-With") != "fetch"):
        return JSONResponse(
            status_code=403,
            content={"detail": "Missing X-Requested-With header (CSRF guard)."},
        )

    # Who this request is, when Cloudflare Access signed them in (see
    # app/core/identity.py). Set before the route runs, reset after, so a
    # decision is recorded against the person who made it.
    who = None
    if settings.access_identity:
        who = await run_in_threadpool(person_from_headers, request.headers)
        if who is None and request.url.path not in UNAUTHENTICATED_PATHS:
            return JSONResponse(status_code=401,
                                content={"detail": "Sign in through Cloudflare Access."})
    who_token = set_request_user(*(who or (None, None)))
    try:
        return await _with_security_headers(request, call_next)
    finally:
        reset_request_user(who_token)


async def _with_security_headers(request: Request, call_next):

    # A fresh nonce per response: base.html stamps it on every inline <script>,
    # and the policy below allows exactly those. Unguessable, so a script an
    # attacker manages to inject cannot carry it.
    nonce = secrets.token_urlsafe(18)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    # Set here rather than per-route for the same reason as above: the VM half
    # already sends these and this side sent none.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    # Acted on over HTTPS only (the server deployment); ignored on plain-HTTP
    # localhost. No includeSubDomains: other hosts are not this app's.
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    # Estate data is not for a shared or back-button cache. Pages and static files keep their own caching.
    if request.url.path.startswith(("/api/", f"{VM_MOUNT_PATH}/api/")):
        response.headers.setdefault("Cache-Control", "no-store")
    if settings.csp in ("enforce", "report"):
        name = ("Content-Security-Policy" if settings.csp == "enforce"
                else "Content-Security-Policy-Report-Only")
        response.headers.setdefault(name, csp_policy(nonce))
    return response


# Outermost, so it covers every route and the /vmapi mount: see
# app/core/bodylimit.py.
app.add_middleware(BodyLimit)


class VersionedStatic(StaticFiles):
    """Static files, cached for good when the URL carries ?v=.

    Every page already links its CSS and JS as `?v={{ assets_version }}`, which
    changes whenever one of those files does -- so a versioned URL names one
    exact file forever, and the browser may keep it. Without this header it
    still asked "has this changed?" for all four on every page load: four
    round-trips to be told 304, every navigation.

    A request WITHOUT ?v= keeps the default (revalidate every time), because
    nothing guarantees that URL still means the same bytes tomorrow.
    """

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        if response.status_code == 200 and query.get("v"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


app.mount("/static", VersionedStatic(directory=str(HERE / "static")), name="static")

# The VM dashboard is a Flask app mounted as a sub-application. It is mounted
# BEFORE the page routes below are declared, but Starlette matches mounts and
# routes by path, not by order, so the two never contend: nothing in this app
# answers on /vm.
#
# A failure here does not stop the server. The two dashboards have different
# dependency sets (Flask, requests, keyring vs. httpx, SQLAlchemy), and a missing
# one of those should cost the VM half only -- an analyst who came here for the
# threat wall should not be met with a dead port because a PDF library is absent.
VM_MOUNTED = False
try:
    from app.vm_mount import build as _build_vm

    app.mount(VM_MOUNT_PATH, _build_vm(), name="vm")
    VM_MOUNTED = True
    log.info("VM dashboard mounted at %s/", VM_MOUNT_PATH)
except Exception:
    log.exception(
        "VM dashboard NOT mounted - %s will 404. Exposure Wall is unaffected. "
        "Most likely a missing dependency: pip install -r requirements.txt",
        VM_MOUNT_PATH,
    )

for module in (wall, intake, threats, vendors, ai, health, reconcile, freshness,
               intel, jobs, software, brief, chat, transfer, fixes, articles, report, tracked, raising, patch_tuesday,
               funnel, accents, insights, toolkit):
    app.include_router(module.router)


# ---------------------------------------------------------------- pages

# The nav: grouped by what someone comes to do,
# not by which source a page reads. Posture is everyone's landing page -- the
# board's view, with what to act on first. Act is the team's daily work. Intel
# is what is being said about software we run. Evidence & admin is how the
# board works: collection, intake, the raw sweeps, settings. The Wall and the
# VM Overview were retired into these (their tiles already had homes here).
NAV = [
    ("Posture", [
        ("posture", "Posture", "/"),
    ]),
    ("Act", [
        # The ranked action queue and every tracked threat with its decisions
        # (was the Wall's queue and the Analyst page).
        ("queue", "Queue", "/queue"),
        # One flaw followed across every source, with the team's notes.
        # Its link carries a count of events with unseen developments.
        ("tracked", "Tracked events", "/tracked"),
        ("vm_patching", "Patching", "/vm/patching"),
        ("vm_exposure", "Exposure", "/vm/exposure"),
        ("vm_coverage", "Coverage", "/vm/coverage"),
    ]),
    ("Intel", [
        ("intel", "Intel", "/intel"),
        ("supply", "Supply chain", "/supply"),
        ("ai", "AI threats", "/ai"),
        ("patch_tuesday", "Patch Tuesday", "/patch-tuesday"),
        ("articles", "Article check", "/articles"),
        ("chat", "AI chat", "/chat"),
    ]),
    ("Evidence & admin", [
        # "Collection", not "Freshness", on screen. The page key stays "freshness" -- it is the template, the API and the
        # tests' name for it -- and /freshness redirects here.
        ("freshness", "Collection", "/collection"),
        ("intake", "Intake", "/intake"),
        ("vm_sweeps", "Sweeps", "/vm/sweeps"),
        ("vm_software", "Software", "/vm/software"),
    ]),
]

# Kept for the footer sentence, which points at the patching side by name.
VM_LINK = ("/vm/patching", "vulnerability management")


# Every file a page links with ?v= must be here: those URLs are served immutable
# (see VersionedStatic), so one left out would keep being served stale after an
# edit. A test reads the pages' links and checks each one is listed.
VERSIONED_ASSETS = ("style.css", "wall.js", "vm.css", "vm.js", "cvesearch.js", "brief.js",
                    "chat.js", "transfer.js", "look.css", "look.js", "fonts/fonts.css",
                    "articles.js", "tracked.js", "patch_tuesday.js",
                    "visuals.css", "visuals.js", "accents.css", "accents.js",
                    "insights.css", "insights.js", "toolkit.css", "toolkit.js")


# See _context: the one switch between the page looks.
LOOK = "next"


def assets_version() -> str:
    """Cache-buster for the stylesheet and script.

    Without it a browser keeps serving an old style.css after a change, and the
    page it renders is not the page the code describes - which is a confusing
    thing to debug and a worse thing to demo.
    """
    newest = 0.0
    for name in VERSIONED_ASSETS:
        path = HERE / "static" / name
        if path.exists():
            newest = max(newest, path.stat().st_mtime)
    return str(int(newest))


def _context(request: Request, view: str, session: Session) -> dict:
    return {
        "view": view,
        "nav": NAV,
        "vm_link": VM_LINK,
        "vm_mounted": VM_MOUNTED,
        # Every page, not just the VM ones: the top-bar CVE search calls it.
        "vm_mount": VM_MOUNT_PATH,
        "mock": settings.mock_inventory,
        "now": datetime.now(timezone.utc).replace(tzinfo=None),
        "assets_version": assets_version(),
        # The page look, for every page (base.html). "next" is the current
        # look (static/look.css, look.js); "" brings back the old
        # two-row top bar, which base.html still carries for exactly that.
        "look": LOOK,
        # Every inline <script> carries it; see csp_policy.
        "csp_nonce": getattr(request.state, "csp_nonce", ""),
        # Freshness must not say "runs itself at 07:00" while nothing does.
        "auto_refresh": settings.auto_refresh,
        "refresh_at": f"{settings.scheduled_hour:02d}:00",
        # Shown next to the decision buttons so the analyst can see what a
        # decision will actually be recorded against, before making one.
        "operator": current_user(),
        # The rail's badge on Tracked events: events with developments nobody
        # has opened yet. A handful of rows; never costs a page if it fails.
        "tracked_new": _tracked_new(session),
    }


@app.exception_handler(404)
async def not_found(request: Request, exc):
    """A missing PAGE gets a page in the shell, with the nav to get back
    (it was the raw JSON {"detail":"Not Found"}). API paths, the
    VM mount and static files keep FastAPI's JSON answer, which callers and
    tests read."""
    path = request.url.path
    detail = getattr(exc, "detail", None) or "Not Found"
    if (path.startswith(("/api/", "/static/", f"{VM_MOUNT_PATH}/"))
            or path == VM_MOUNT_PATH
            or "text/html" not in request.headers.get("accept", "")):
        return JSONResponse({"detail": detail}, status_code=404,
                            headers=getattr(exc, "headers", None))
    from app.db import SessionLocal

    def render():
        with SessionLocal() as session:
            ctx = _context(request, "", session)
        ctx["missing_path"] = path[:200]
        return templates.TemplateResponse(request, "not_found.html", ctx, status_code=404)

    return await run_in_threadpool(render)


def _tracked_new(session: Session) -> int:
    try:
        from app.core.tracked_events import new_count

        return new_count(session)
    except Exception:  # noqa: BLE001 -- a badge must never cost a page
        log.debug("tracked events badge unavailable", exc_info=True)
        return 0


def _moved(to: str, request: Request | None = None, keep_query: bool = True):
    """A page that moved in the restructure: old bookmarks, links
    in notes and tickets still land, with their filters."""
    from fastapi.responses import RedirectResponse

    q = request.url.query if (request is not None and keep_query) else ""
    return RedirectResponse(f"{to}?{q}" if q else to, status_code=308)


@app.get("/", response_class=HTMLResponse)
def page_posture(request: Request, session: Session = Depends(get_session)):
    """Everyone's landing page: where we stand, what to act on first, trends,
    known-exploited, governance. The board report it replaced lived at
    /vm/reports; its PDF export and AI summary are here unchanged."""
    ctx = _context(request, "posture", session)
    ctx["vm_mount"] = VM_MOUNT_PATH
    ctx["stale_scan_days"] = max(1, settings.stale_scan_hours // 24)
    return templates.TemplateResponse(request, "vm/reports.html", ctx)


@app.get("/wall", include_in_schema=False)
def page_wall_moved():
    return _moved("/")


@app.get("/intake", response_class=HTMLResponse)
def page_intake(request: Request, session: Session = Depends(get_session)):
    return templates.TemplateResponse(request, "intake.html", _context(request, "intake", session))


@app.get("/queue", response_class=HTMLResponse)
def page_queue(request: Request, session: Session = Depends(get_session)):
    """The ranked action queue, then every tracked threat with the board's
    verdict and the team's decisions (the Wall's queue and the Analyst page)."""
    return templates.TemplateResponse(request, "analyst.html", _context(request, "queue", session))


@app.get("/analyst", include_in_schema=False)
def page_analyst_moved(request: Request):
    # The Analyst page's filters ride in the hash (#q=...), which the browser
    # keeps across a redirect by itself.
    return _moved("/queue", request)


@app.get("/supply", response_class=HTMLResponse)
def page_supply(request: Request, session: Session = Depends(get_session)):
    return templates.TemplateResponse(request, "supply.html", _context(request, "supply", session))


@app.get("/ai", response_class=HTMLResponse)
def page_ai(request: Request, session: Session = Depends(get_session)):
    from seed.ai_content import NEWEST_ENTRY
    return templates.TemplateResponse(request, "ai.html",
                                      {**_context(request, "ai", session), "curated_newest": NEWEST_ENTRY})


@app.get("/intel", response_class=HTMLResponse)
def page_intel(request: Request, session: Session = Depends(get_session)):
    return templates.TemplateResponse(
        request, "intel.html", _context(request, "intel", session))


@app.get("/collection", response_class=HTMLResponse)
def page_collection(request: Request, session: Session = Depends(get_session)):
    return templates.TemplateResponse(
        request, "freshness.html", _context(request, "freshness", session))


@app.get("/freshness", include_in_schema=False)
def page_freshness_moved():
    """The page's old address (renamed Collection), kept so bookmarks
    and links in old notes still land."""
    from fastapi.responses import RedirectResponse

    return RedirectResponse("/collection", status_code=308)


@app.get("/chat", response_class=HTMLResponse)
def page_chat(request: Request, session: Session = Depends(get_session)):
    return templates.TemplateResponse(request, "chat.html", _context(request, "chat", session))


@app.get("/articles", response_class=HTMLResponse)
def page_articles(request: Request, session: Session = Depends(get_session)):
    """The article check (app/core/article_check.py): is this article us?"""
    ctx = _context(request, "articles", session)
    ctx["article_web_search"] = settings.article_web_search
    return templates.TemplateResponse(request, "articles.html", ctx)


@app.get("/tracked", response_class=HTMLResponse)
def page_tracked(request: Request, session: Session = Depends(get_session)):
    """Tracked events (app/core/tracked_events.py): one flaw, every source."""
    return templates.TemplateResponse(request, "tracked.html", _context(request, "tracked", session))


# ---------------------------------------------------------- vuln management
# Server-rendered shells only. Each page fetches its own data from the Flask app
# at /vmapi in the browser -- the same JSON the retired single-file dashboard
# used. Keeping the data path unchanged means this rebuild is a front end, not a
# reimplementation of the vendor integrations.


def _vm(request: Request, view: str, template: str, session: Session):
    ctx = _context(request, view, session)
    ctx["vm_mount"] = VM_MOUNT_PATH
    # The scan-age threshold is a calibrated setting, not a number to retype in
    # a template: the wall and these pages must call the same host stale.
    ctx["stale_scan_days"] = max(1, settings.stale_scan_hours // 24)
    return templates.TemplateResponse(request, f"vm/{template}", ctx)


@app.get("/vm", include_in_schema=False)
@app.get("/vm/overview", include_in_schema=False)
def page_vm_overview_moved():
    """Retired: its figures are on Posture, its host tables on
    Exposure."""
    return _moved("/")


@app.get("/vm/exposure", response_class=HTMLResponse)
def page_vm_exposure(request: Request, session: Session = Depends(get_session)):
    return _vm(request, "vm_exposure", "exposure.html", session)


@app.get("/vm/coverage", response_class=HTMLResponse)
def page_vm_coverage(request: Request, session: Session = Depends(get_session)):
    return _vm(request, "vm_coverage", "coverage.html", session)


@app.get("/vm/sweeps", response_class=HTMLResponse)
def page_vm_sweeps(request: Request, session: Session = Depends(get_session)):
    return _vm(request, "vm_sweeps", "sweeps.html", session)


@app.get("/vm/software", response_class=HTMLResponse)
def page_vm_software(request: Request, session: Session = Depends(get_session)):
    # Sits in the vuln-management nav because that is who reads it, but unlike
    # its neighbours its data comes from THIS half's SQLite (the v3 console
    # inventory) rather than from /vmapi. See app/routes/software.py.
    return _vm(request, "vm_software", "software.html", session)


@app.get("/vm/patching", response_class=HTMLResponse)
def page_vm_patching(request: Request, session: Session = Depends(get_session)):
    return _vm(request, "vm_patching", "patching.html", session)


@app.get("/patch-tuesday", response_class=HTMLResponse)
def page_patch_tuesday(request: Request, session: Session = Depends(get_session)):
    """One Microsoft release at a time (was Reports -> Patch Tuesday)."""
    return _vm(request, "patch_tuesday", "patch_tuesday.html", session)


@app.get("/vm/reports", include_in_schema=False)
def page_vm_reports_moved(request: Request):
    """The board report is Posture now; its Patch Tuesday tab its own page."""
    params = dict(request.query_params)
    if params.pop("tab", None) == "patch-tuesday":
        from urllib.parse import urlencode

        return _moved("/patch-tuesday" + (f"?{urlencode(params)}" if params else ""), keep_query=False)
    return _moved("/", request)


if __name__ == "__main__":  # python -m app.main
    import uvicorn

    banner = [
        "",
        f"  Exposure Dashboard      http://127.0.0.1:{settings.port}",
        f"    Posture                       http://127.0.0.1:{settings.port}/",
        # Both of these are pages. VM_MOUNT_PATH is deliberately NOT offered: it
        # is the JSON API, its "/" returns 410, and printing it invited people to
        # open the superseded single-file dashboard instead of the real UI.
        f"    Patching                      http://127.0.0.1:{settings.port}/vm/patching"
        + ("" if VM_MOUNTED else "   [NOT MOUNTED - see the log above]"),
        "  Ctrl + C to stop.",
        "",
    ]
    print(chr(10).join(banner))
    # No access log: its lines carry each request's query string, which names
    # hosts and addresses. Errors still go to the log,
    # and the VM half logs path and status itself.
    uvicorn.run("app.main:app", host="127.0.0.1", port=settings.port, reload=False,
                access_log=False)
