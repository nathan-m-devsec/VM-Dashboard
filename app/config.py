"""Settings. Everything configurable lives here; nothing reads os.environ directly."""
from __future__ import annotations

import os as _os
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT / ".env", env_prefix="EW_", extra="ignore"
    )

    # 8000 and 8010 are the two original dashboards' ports; this app hosts BOTH
    # of them in one process, so it takes neither and they can still be run
    # side-by-side from their old folders while this one is being checked out.
    port: int = 8020
    # LIVE ESTATE DATA, kept OUT of the project folder: a project folder may
    # sit in a cloud-synced directory (see vm/datadirs.py).
    # In .env these are absolute paths under AppData\Local; relative values are
    # taken from the project root (the old layout, still the default).
    db_path: str = "data/exposurewall.db"
    data_dir: str = "data"                 # locks, small caches, DB backups
    vm_cache_dir: str = "vm/cache"         # the VM half's caches + console pins

    # Who decisions are recorded against. Empty means "ask the operating
    # system", which is right for a single-analyst desktop tool. Set it when
    # the process runs as a service account whose name names nobody.
    # See app/core/identity.py - this is deliberately server-side.
    operator: str = ""

    # Who is at the keyboard, on the server. The server sits
    # behind Cloudflare Access (SSO via Entra), which signs in every request
    # and passes who it is. With this on, each triage decision is recorded
    # against the signed-in person -- "firstname.lastname@<domain>" becomes
    # "Firstname Lastname" -- instead of the service account everyone shares.
    # Off on a laptop: nothing there sets the headers, and trusting them would
    # let any local caller claim to be anyone.
    access_identity: bool = False
    # Who may export, download or import the dashboard's history, and download
    # the VM half's backup, behind Cloudflare Access: verified emails, comma-
    # separated (app/core/admins.py), e.g.
    # "alex.analyst@example.com". Empty by default: behind Cloudflare Access
    # nobody may export or import until it is set. Ignored on a laptop
    # (EW_ACCESS_IDENTITY off).
    transfer_admins: str = ""
    # The identity comes from Cloudflare's signed token (Cf-Access-Jwt-
    # Assertion), verified against the team's public keys, and these two are
    # what it is checked against. Set both on the server: without them nobody
    # is identified and every decision is recorded as "unidentified".
    #   team domain: e.g. acme.cloudflareaccess.com
    #   aud: the Application Audience (AUD) tag of the Access application
    access_team_domain: str = ""
    access_aud: str = ""
    # Emails at this domain are turned into names; any other is kept as is.
    access_email_domain: str = "example.com"

    # The web addresses the dashboard answers on, besides this machine's own
    # (127.0.0.1, localhost, ::1, always allowed). Comma-separated host names,
    # no scheme or port. A request addressed to anything else is refused,
    # which is what stops a web page using DNS rebinding to reach a dashboard
    # on the laptop it is open on. On the server, behind Cloudflare
    # Access (EW_ACCESS_IDENTITY on), leaving it empty answers any name, so the
    # deployment needs no new setting; set it to the published address to
    # have the check there too.
    allowed_hosts: str = ""

    # A ceiling on AI tokens per UTC day across the brief, questions and chat.
    # The ledger (app/core/ai_usage.py) already counts
    # them; past this a request is refused until midnight UTC. 0 turns it off.
    ai_daily_token_budget: int = 3_000_000
    # One person, or a script looping on the chat, could spend the whole day's budget and leave the refresh's AI
    # steps (package names from news, tracked events, Patch Tuesday) with
    # nothing. This share of the budget is held back for them; everything
    # else stops at the rest. 0 holds nothing back.
    ai_refresh_reserve_pct: int = 20
    # Questions (chat and single questions) one person may ask per rolling
    # hour. 0 turns the limit off.
    ai_questions_per_hour: int = 30

    nvd_api_key: str = ""
    github_token: str = ""
    # VulnCheck's KEV is a superset of CISA's - the same "exploited in the
    # wild" claim, sourced more widely. Free tier, but it needs a key, and
    # without one the collector reports itself DISABLED rather than failing:
    # a feed nobody configured is not a feed that broke.
    vulncheck_api_key: str = ""

    collect_window_days: int = 7

    # CVE data needs a far wider window than news. News is about what happened
    # this week; a vulnerability affecting our Tomcat does not stop mattering
    # because it was published last month. At 7 days we held only 27% of the
    # CVEs Rapid7 flags on the same hosts - almost all of that gap was the
    # window, not the matching (the join itself measured 99.4% accurate).
    #
    # The window is KEY-DEPENDENT because NVD re-enriches its whole corpus in
    # bulk: 7 days returned 7,700 CVEs but 90 days returned 368,000. At the
    # unkeyed rate of 5 requests/30s that is ~20 minutes of pure rate limiting;
    # with a free API key (50/30s) the same sweep is ~2.5 minutes. So without a
    # key we take a narrower window rather than a sweep that never finishes.
    # Set EW_NVD_API_KEY and this widens automatically.
    # NVD caps a single query at 120 days.
    # NVD can re-enrich records in bulk, so a last-modified window may return
    # many older CVEs. Keep the window small enough for row-by-row upserts.
    #
    # 30 days is the working setting. Going wider needs bulk writes first, not
    # a bigger number here. Recency for the USER is handled by the published-
    # date filter on the views, which is the axis people actually think in.
    nvd_window_days_keyed: int = 30
    nvd_window_days_unkeyed: int = 30

    @property
    def nvd_window_days(self) -> int:
        return self.nvd_window_days_keyed if self.nvd_api_key else self.nvd_window_days_unkeyed
    http_timeout: float = 30.0
    http_retries: int = 3

    # If the last successful scheduled refresh is older than this when the app
    # starts (or at any half-hourly check), it runs one now. Sized against the
    # daily schedule: a server down overnight and back at 09:00 is ~26h stale
    # and catches up, while restarting the app twice in a morning does not.
    catchup_after_hours: int = 20
    # The daily refresh: the FULL refresh, all 16 steps, at this hour local
    # time. Europe/London so it stays 07:00 for the team through the clock
    # changes; a UTC hour would move to 08:00 every summer. The full refresh
    # includes the console sweeps, so it suits a server; on a laptop the
    # sweeps' VPN cannot be relied on that early.
    scheduled_hour: int = 7
    scheduled_timezone: str = "Europe/London"
    # At start-up, close job_run rows a previous server process left "running"
    # (app/main.py._abandon_orphaned_runs). Off only in the test suite, whose
    # TestClient starts the app beside a real server on the same database and
    # must not close that server's genuinely running jobs.
    close_orphaned_runs: bool = True

    # ------------------------------------------------------------ security
    # Audit #9: /docs, /redoc and /openapi.json publish a map of every route,
    # the write routes included. Off unless asked for (EW_API_DOCS=true locally).
    api_docs: bool = False
    # Audit #10: Content-Security-Policy. "enforce" (default), "report" (sends
    # Content-Security-Policy-Report-Only: violations show in the browser
    # console but nothing is blocked -- for checking a change), or "off".
    csp: str = "enforce"

    # ------------------------------------------------------------ AI brief
    # The OpenAI key lives in Credential Manager (vm/set_openai_key.py), never
    # here. The model is whatever the key can use: list /v1/models on the key
    # and pick from what it shows (an older common default such as gpt-4o-mini
    # may not be among them); the setting is EW_OPENAI_MODEL /
    # EW_OPENAI_ASK_MODEL. The brief needs a model that covers every section in
    # order with exact counts (~25 s): in comparison, a faster model (5 s)
    # merged counts into ranges and skipped sections, and another covered only
    # the action queue. A project can lose access to a model (HTTP 403 "does
    # not have access to model"); pick its successor from the list.
    openai_model: str = "gpt-6.2-sol"
    # Typed questions (ask_ai) need function tools, which the key's reasoning models
    # (gpt-6.1-sol, gpt-6-astra, gpt-6-luna, gpt-5.6-terra) refuse on
    # /chat/completions but accept on /v1/responses. So questions
    # go through Responses, with store=false, on the strongest model. gpt-4.1
    # also works and is faster, but answered more narrowly.
    openai_ask_model: str = "gpt-6.2-sol"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_timeout: float = 90.0
    # Hostnames and repository names go to OpenAI as HOST-n / REPO-n unless
    # this is set. A data-governance call, not a technical one -- see brief_facts.
    brief_send_hostnames: bool = False
    # Package names read out of security news by the AI
    # (app/core/package_news.py). Only the article's public title, summary and
    # link are sent. Off = the step is skipped with that reason, not failed.
    # The cap is articles asked per refresh, so a burst of supply-chain news
    # cannot run up the bill. The timeout is per article: 90 s, like
    # openai_timeout, because 30 s would routinely cut off the reasoning model;
    # the step's own run budget is what bounds the refresh
    # (package_news.RUN_BUDGET_S), and a timeout does not use up an article's
    # retries.
    ai_package_news: bool = True
    ai_package_news_cap: int = 25
    ai_package_news_timeout: float = 90.0
    # Tracked events (app/core/tracked_events.py): the AI judges
    # whether an article naming an event's alias but not its CVE is about it,
    # and writes each event's "what changed". Public article text and CVE ids
    # only. The cap is matching calls per refresh; summaries are capped apart
    # (tracked_events.MAX_SUMMARIES). Off: alias matches are kept only from a
    # title, and no summary is written.
    ai_tracked_events: bool = True
    ai_tracked_events_cap: int = 25
    # Patch Tuesday (app/core/patch_tuesday.py): the AI writes each
    # month's summary and "what to do first" from Microsoft's figures and that
    # month's articles. Public CVE data, counts and article text only. Off: the
    # tab still draws, with the rule-based order and no write-up.
    ai_patch_tuesday: bool = True
    # The article check (app/core/article_check.py): a pasted link
    # or article is researched from public sources, then checked against the
    # board. Each check makes several AI calls, so a person may run at most
    # this many per UTC day; 0 turns the limit off. The people named here are
    # not limited: comma-separated. Behind Cloudflare Access only entries with
    # an @ count, matched against the signed-in email; on a laptop an entry is
    # matched against the operator (EW_OPERATOR, or the Windows user name).
    article_check_daily_limit: int = 10
    article_check_unlimited: str = ""
    # On = the research step may use OpenAI's web search when the article and
    # the public CVE records do not cover the issue. It only ever sees the
    # article and public records, never anything about the estate. Off (the
    # default) = trusted sources only: a key that refuses web search would
    # make each check pay for one refused call first.
    article_web_search: bool = False

    # Off = no 06:00 run, no startup catch-up, no 30-minute catch-up poll; every
    # refresh is started by hand. Turned off (EW_AUTO_REFRESH=false in .env) while
    # the dashboard is still being built, because restarting the server to test
    # a change was itself starting a 25-minute refresh -- before the VPN, which is
    # accepted by hand and expires, was even up, so the console stages failed.
    # The Freshness page and /healthz both say when it is off.
    auto_refresh: bool = True

    # Build the slowest pages' in-memory indexes in the background just after
    # start-up (app/core/warmup.py), so the first person to open fix groups, a
    # CVE drawer or Intel after a restart does not wait 10-22s. Read-only.
    warm_caches: bool = True

    # Drives the "Mock data" badge and the footer note. Guardrail 1.
    mock_inventory: bool = True

    # Scan-age threshold for NOT_SCANNED. Section 5.
    #
    # Agents report on their own cadence. Allow a week before treating an
    # otherwise reporting device as stale.
    stale_scan_hours: int = 168

    # ---------------------------------------------------------------- Rapid7
    # The console ENDPOINT is configuration, not a secret, so it lives here.
    # The console CREDENTIALS are secrets and live only in the Windows
    # Credential Manager, under the service named below. Nothing that could
    # authenticate as anyone belongs in this file or in .env.
    rapid7_console_url: str = ""
    rapid7_credential_service: str = "rapid7_console_uk_automation"
    # The console's self-signed certificate, as a PEM file, to pin TLS to
    # (EW_RAPID7_CONSOLE_CA). Relative paths are taken from the project root.
    # Empty = ordinary TLS verification against the system trust store. The
    # optional SHA-256 (hex, colons allowed) is cross-checked against the PEM on
    # load, so swapping the file cannot silently re-point the collector.
    rapid7_console_ca: str = ""
    rapid7_console_sha256: str = ""

    @property
    def db_file(self) -> Path:
        return (ROOT / self.db_path).resolve()

    @property
    def db_url(self) -> str:
        p = self.db_file
        p.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{p}"

    @property
    def data_path(self) -> Path:
        return (ROOT / self.data_dir).resolve()

    @property
    def vm_cache_path(self) -> Path:
        return (ROOT / self.vm_cache_dir).resolve()

    @property
    def user_agent(self) -> str:
        """Who we are, plus the client we actually use.

        The trailing library token is load-bearing, not decoration: CISA is
        behind Akamai, which allowlists known client tokens and 403s the rest --
        the string without it was refused outright. See the note in git/comments
        above this property for the measured table. Read from the installed
        httpx so an upgrade cannot leave us claiming a version we do not run.
        """
        try:
            import httpx
            client = f" python-httpx/{httpx.__version__}"
        except Exception:               # never let a UA lookup break a collector
            client = ""
        return ("ExposureWall/0.1 (Exposure Dashboard threat-intel; "
                f"contact security){client}")


HOME_DEMO = _os.environ.get("EW_HOME_DEMO") == "1"
settings = Settings(_env_file=None) if HOME_DEMO else Settings()

# The VM half (vm/, flat modules) does not read this file. It resolves the same
# two folders through vm/datadirs.py, environment first -- so they are exported
# here, and both halves of one process cannot disagree about where the shared
# lock and the caches are.
_os.environ.setdefault("EW_DATA_DIR", str(settings.data_path))
_os.environ.setdefault("EW_VM_CACHE_DIR", str(settings.vm_cache_path))
# The same for the console URL, which the VM half falls back to when no
# base_url secret is stored (vm/rapid7_console._cfg).
if settings.rapid7_console_url:
    _os.environ.setdefault("EW_RAPID7_CONSOLE_URL", settings.rapid7_console_url)
# And the pinned console certificate (vm/rapid7_console reads the same variable).
if settings.rapid7_console_ca:
    _os.environ.setdefault("EW_RAPID7_CONSOLE_CA",
                           str((ROOT / settings.rapid7_console_ca).resolve()))


def _export_dotenv_secrets() -> None:
    """SECRET__* lines in a laptop's .env reach vm/secrets_store too.

    In the container docker compose puts every line of the env file into the
    environment; pydantic here reads only the EW_ ones, and only into
    `settings`. Without this a secret written in .env would work on the server
    and silently not on a laptop. A variable already in the environment wins.
    """
    path = ROOT / ".env"
    if not path.exists():
        return
    try:
        from dotenv import dotenv_values
    except ImportError:
        return
    for key, value in dotenv_values(path).items():
        if key.startswith("SECRET__") and value:
            _os.environ.setdefault(key, value)


if not HOME_DEMO:
    _export_dotenv_secrets()
