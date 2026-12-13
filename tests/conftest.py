"""Suite-wide guards for the threat-intel half's tests."""
import pytest


@pytest.fixture(autouse=True, scope="session")
def _safe_before_anything_starts():
    """The settings that keep a test run's copy of the app off the real
    server's work, set for the WHOLE session, before any fixture runs.

    The per-test version below is not enough on its own: a module-scoped
    fixture is set up before it, and one that opens TestClient(app) runs the
    app's start-up with the real defaults. During a live refresh, that
    start-up would close the real server's running refresh as "abandoned"
    (see app/core/instance.py for the lock fix). Session scope is
    set up first of all.

    auto_refresh is forced off the same way, whatever .env or the environment
    says. In a checkout with no .env (so the default, on), each module-scoped
    TestClient would start the app's one scheduler and leave it running for
    the rest of its module, so a test that boots lifespan itself would hit
    SchedulerAlreadyRunningError, and the "off" test would see the client's jobs.
    A running scheduler also queues the catch-up a minute in, which would
    start a real refresh from inside the test run. Tests of the schedule turn
    it on themselves (monkeypatch), inside their own short-lived lifespan."""
    from app.config import settings

    saved = (settings.close_orphaned_runs, settings.auto_refresh, settings.allowed_hosts,
             settings.warm_caches)
    settings.close_orphaned_runs = False
    settings.auto_refresh = False
    settings.allowed_hosts = "testserver"
    # Each TestClient start-up would otherwise build the warm-up's indexes
    # against whatever database the test points at (app/core/warmup.py).
    settings.warm_caches = False
    yield
    (settings.close_orphaned_runs, settings.auto_refresh, settings.allowed_hosts,
     settings.warm_caches) = saved


@pytest.fixture(autouse=True)
def _answer_the_test_client(monkeypatch):
    """TestClient addresses every request to "testserver", which the host
    check refuses like any other unknown name (app/main.py). Allow it, as the
    server allows its own published address through EW_ALLOWED_HOSTS. Tests of
    the check itself set their own."""
    from app.config import settings

    monkeypatch.setattr(settings, "allowed_hosts", "testserver")


@pytest.fixture(autouse=True)
def _no_live_database_backups(monkeypatch):
    """The day's first refresh copies the live database (app/core/dbbackup.py).
    Tests drive run_morning and the job launcher with their stages faked, and
    without this each would copy the real ~430 MB file into the real backups
    folder. Tests of the backup itself call snapshot() with temporary paths."""
    monkeypatch.setattr("app.core.dbbackup.daily_snapshot", lambda: None)


@pytest.fixture(autouse=True)
def _no_live_retention(request, monkeypatch):
    """The full refresh prunes old rows and the VM drawer caches first
    (app/jobs/retention.py). Tests faking a full refresh must not delete files
    from the real VM cache folder; tests of that step mark real_retention."""
    if "real_retention" in request.keywords:
        return
    monkeypatch.setattr("app.jobs.morning._retention", lambda trigger: None)


@pytest.fixture(autouse=True)
def _free_refresh_slot():
    """Tests replace the launcher with one that never runs a job, so nothing
    releases the one-refresh slot (app/core/runguard.py). Free it per test."""
    from app.core import runguard

    runguard.reset()
    yield
    runguard.reset()


@pytest.fixture(autouse=True)
def _leave_real_runs_alone(monkeypatch):
    """TestClient(app) runs the app's start-up, which closes runs a previous
    server left "running" -- against whatever database the settings name. On a
    laptop that is the live one, possibly with a real refresh in progress in
    the real server. Tests of the clean-up itself turn it back on, on a
    temporary database."""
    from app.config import settings

    monkeypatch.setattr(settings, "close_orphaned_runs", False)


@pytest.fixture(scope="session")
def live_data():
    """For the few tests that read the REAL database through the app.

    They check properties of whatever the board holds (a group's count matches
    the rows it opens, and so on), so they need a database with resolved
    findings in it. A fresh clone, a container build and the GitHub runner have
    none: there they skip, saying why, the way the acceptance tests skip when
    no server is running -- rather than fail on an empty board (as a CI run
    with an empty data folder would)."""
    from sqlalchemy import create_engine, text

    from app.config import settings

    if not settings.db_file.exists():
        pytest.skip("needs the live database (none here: fresh clone or CI)")
    try:
        engine = create_engine(settings.db_url)
        with engine.connect() as conn:
            findings = conn.execute(text("SELECT COUNT(*) FROM finding")).scalar() or 0
        engine.dispose()
    except Exception as exc:
        pytest.skip(f"needs the live database ({type(exc).__name__})")
    if not findings:
        pytest.skip("needs the live database (this one has no resolved findings)")


@pytest.fixture(autouse=True)
def _no_ai_usage_writes(monkeypatch):
    """brief_ai.post writes every OpenAI call to the AI usage ledger
    (app/core/ai_usage.py), on a thread, to the database the settings name --
    the live one on a laptop. Tests fake OpenAI and must not leave rows there;
    the ledger's own tests put a direct write to a temporary database back."""
    monkeypatch.setattr("app.core.ai_usage._spawn", lambda fn, *a: None)


@pytest.fixture(autouse=True)
def _fresh_question_counts():
    """The per-person hourly question limit (app/core/ai_limits.py) counts in
    process memory; every test starts with nobody having asked anything."""
    from app.core import ai_limits
    ai_limits.reset()
    yield
    ai_limits.reset()


@pytest.fixture(autouse=True)
def _no_live_crowdstrike_reports(monkeypatch):
    """The CrowdStrike reports collector reads the VM cache, which on a laptop
    is the real one: a collect test would file real reports. Every test sees
    none; tests of the collector hand it their own."""
    from app.collectors import crowdstrike_reports

    monkeypatch.setattr(crowdstrike_reports, "_stored", lambda: None)


@pytest.fixture(autouse=True)
def _no_live_manageengine(request, monkeypatch):
    """The article check, tracked events and Patch Tuesday ask ManageEngine
    about servers (app/core/server_patch.py). On a laptop with its credentials
    in the keyring and a pull in the real VM cache, a test would call Zoho for
    real. Every test sees "never pulled"; tests of that module mark
    real_manageengine and give it a fake cache."""
    if "real_manageengine" in request.keywords:
        return
    from app.core import server_patch

    monkeypatch.setattr(server_patch, "load", lambda: (None, None))
    monkeypatch.setattr(server_patch, "for_cves", lambda cves, live=False: {"at": None, "by_cve": {}})
    monkeypatch.setattr(server_patch, "refresh_watch", lambda session: {"looked_up": 0, "problem": None})
