"""Ready for the server.

Infra's checklist, before they build the VM: containerise it, drive everything
from environment variables, list every setting and secret in .env.example with
no values, keep real secrets and live data out of Git, and document it. These
pin the parts of that the code can check.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vm"))

import secrets_store  # noqa: E402

DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
DOCKERIGNORE = (ROOT / ".dockerignore").read_text(encoding="utf-8")
GITIGNORE = (ROOT / ".gitignore").read_text(encoding="utf-8")
EXAMPLE = (ROOT / ".env.example").read_text(encoding="utf-8")


def example_keys() -> dict[str, str]:
    out = {}
    for line in EXAMPLE.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip()
    return out


# ------------------------------------------------------------------ secrets

def test_a_secret_is_read_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path))
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    monkeypatch.setattr(secrets_store, "_from_keyring", lambda s, k: None)
    monkeypatch.setenv("SECRET__RAPID7_CONSOLE_UK_AUTOMATION__USERNAME", "svc-reader")
    assert secrets_store.get("rapid7_console_uk_automation", "username") == "svc-reader"


def test_a_mounted_secret_file_wins_over_the_environment(monkeypatch, tmp_path):
    (tmp_path / "ninja__client_id").write_text("from-file\n", encoding="utf-8")
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("SECRET__NINJA__CLIENT_ID", "from-env")
    assert secrets_store.get("ninja", "client_id") == "from-file"


def test_the_environment_wins_over_the_keychain(monkeypatch, tmp_path):
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    monkeypatch.setattr(secrets_store, "_from_keyring", lambda s, k: "from-keychain")
    monkeypatch.setenv("SECRET__OPENAI__API_KEY", "from-env")
    assert secrets_store.get("openai", "api_key") == "from-env"
    monkeypatch.delenv("SECRET__OPENAI__API_KEY")
    assert secrets_store.get("openai", "api_key") == "from-keychain"


def test_an_empty_variable_is_not_a_secret(monkeypatch, tmp_path):
    """.env.example ships every SECRET__ line empty; empty must mean unset."""
    monkeypatch.setattr(secrets_store, "_SECRETS_DIR", str(tmp_path))
    monkeypatch.setattr(secrets_store, "_from_keyring", lambda s, k: None)
    monkeypatch.setenv("SECRET__FRESHSERVICE__API_KEY", "   ")
    assert secrets_store.get("freshservice", "api_key") is None


def secrets_the_code_reads() -> set[tuple[str, str]]:
    import checkmarx

    from app.config import settings

    pairs = {(checkmarx.SERVICE, k) for k in checkmarx.KEYS}
    pairs |= {("manageengine", k) for k in ("client_id", "client_secret", "refresh_token")}
    pairs |= {("crowdstrike_eu", k) for k in ("client_id", "client_secret")}
    pairs |= {("freshservice", "domain"), ("freshservice", "api_key"),
              ("ninja", "client_id"), ("ninja", "client_secret"),
              ("openai", "api_key")}
    pairs |= {(settings.rapid7_credential_service, k) for k in ("username", "password")}
    return pairs


def test_every_secret_the_code_reads_is_named_in_env_example():
    keys = example_keys()
    for service, key in secrets_the_code_reads():
        name = secrets_store.env_name(service, key)
        assert name in keys, f"{name} missing from .env.example"


def test_every_setting_is_named_in_env_example():
    from app.config import Settings

    keys = example_keys()
    for field in Settings.model_fields:
        assert f"EW_{field.upper()}" in keys, f"EW_{field.upper()} missing from .env.example"


def test_env_example_holds_no_secret_values():
    for key, value in example_keys().items():
        if key.startswith("SECRET__") or key.endswith(("_KEY", "_TOKEN")):
            assert value == "", f".env.example gives {key} a value"


def test_no_console_address_is_hard_coded():
    """Infra: "no hard-coded tokens, URLs or paths". The console's internal
    address is configuration (EW_RAPID7_CONSOLE_URL)."""
    for path in list((ROOT / "app").rglob("*.py")) + list((ROOT / "vm").glob("*.py")):
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not re.search(r"\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+\b", text), path


def test_the_vm_console_client_takes_its_url_from_the_environment(monkeypatch):
    import rapid7_console

    monkeypatch.setattr(rapid7_console.secrets_store, "get", lambda s, k: None)
    monkeypatch.setenv("EW_RAPID7_CONSOLE_URL", "https://console.test:3780")
    assert rapid7_console._cfg("eu", "base_url") == "https://console.test:3780"


# ------------------------------------------------------------------- Docker

def test_one_worker_always():
    """SQLite and the in-process scheduler: two workers would be two crons."""
    assert '"--workers", "1"' in DOCKERFILE
    assert '"--host", "0.0.0.0"' in DOCKERFILE


def test_the_container_runs_as_a_non_root_user():
    assert re.search(r"^USER dashboard$", DOCKERFILE, re.M)


def test_the_image_has_a_healthcheck_on_healthz():
    assert "HEALTHCHECK" in DOCKERFILE and "/healthz" in DOCKERFILE


def test_live_data_goes_to_volumes_never_the_image():
    for path in ("EW_DB_PATH: /data/exposurewall.db", "EW_DATA_DIR: /data",
                 "EW_VM_CACHE_DIR: /vm-cache", "dashboard-data:/data",
                 "dashboard-vmcache:/vm-cache"):
        assert path in COMPOSE, path


def test_only_loopback_is_published():
    """The Cloudflare Tunnel on the host is the only way in."""
    ports = re.findall(r'-\s*"([^"]+:\d+:\d+)"', COMPOSE)
    assert ports == ["127.0.0.1:8020:8020"]


def test_the_env_file_is_chosen_at_deploy_time():
    assert "${ENV_FILE:-.env}" in COMPOSE


def test_secrets_data_and_handover_never_reach_the_build():
    for pattern in (".env", "data/", "handover/", "CLAUDE.local.md", "tests/"):
        assert pattern in DOCKERIGNORE.splitlines(), pattern
    copied = re.findall(r"^COPY (\S+)", DOCKERFILE, re.M)
    assert set(copied) <= {"certs/", "requirements.lock", "app/", "vm/", "config/", "seed/"}


def test_the_tls_inspection_ca_is_trusted_by_both_http_stacks():
    assert "update-ca-certificates" in DOCKERFILE
    assert "REQUESTS_CA_BUNDLE=" in DOCKERFILE and "SSL_CERT_FILE=" in DOCKERFILE


# ---------------------------------------------------------------------- Git

@pytest.mark.parametrize("pattern", [".env", "handover/", "CLAUDE.local.md", "data/",
                                     "vm/cache/", "*.fp", "certs/*.crt", "*.zip", ".claude/*"])
def test_never_committed(pattern):
    assert pattern in GITIGNORE.splitlines(), pattern


def test_no_claude_files_are_tracked():
    """Settings, previews, skills and worktrees all stay per machine."""
    lines = GITIGNORE.splitlines()
    assert [l for l in lines if l.startswith("!.claude")] == []


def test_the_template_is_still_tracked():
    assert "!.env.example" in GITIGNORE.splitlines()


# ---------------------------------------------------------------------- docs

@pytest.mark.parametrize("doc", ["README.md", "CLAUDE.md", "docs/ARCHITECTURE.md",
                                 "docs/SETUP.md", "docs/DEPLOY.md", "certs/README.md"])
def test_the_docs_exist(doc):
    assert (ROOT / doc).exists()


@pytest.mark.parametrize("doc", ["README.md", "CLAUDE.md", "docs/ARCHITECTURE.md",
                                 "docs/SETUP.md", "docs/DEPLOY.md"])
def test_the_shared_docs_name_no_real_person_or_address(doc):
    text = (ROOT / doc).read_text(encoding="utf-8")
    assert not re.search(r"\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+\b", text)
    assert "AnalystA" not in text


# ------------------------------------------------------------- the CI check

WORKFLOW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_ci_does_infras_clean_clone_test():
    """"Clone the repo somewhere clean and run docker compose up --build. If
    you've got a working app within about 10 minutes, you're in great shape."""
    assert "actions/checkout@" in WORKFLOW
    assert "docker compose up --build" in WORKFLOW
    assert "Health.Status" in WORKFLOW and "/healthz" in WORKFLOW
    assert "timeout-minutes: 15" in WORKFLOW


def test_ci_never_starts_a_real_refresh():
    """No .env on a runner means the app's default -- schedule the refresh and
    a start-up catch-up -- which would hit real feeds from inside CI."""
    assert 'EW_AUTO_REFRESH: "false"' in WORKFLOW
    assert "EW_AUTO_REFRESH=false" in WORKFLOW


def test_ci_uses_no_secrets_and_can_only_read():
    assert "secrets." not in WORKFLOW
    assert "permissions:\n  contents: read" in WORKFLOW

def test_ci_audits_the_pinned_packages_and_fails_on_a_known_vulnerability():
    """pip-audit on every push, plus weekly on its own,
    and a finding turns the run red."""
    assert "pip-audit --strict" in WORKFLOW and "-r requirements.lock" in WORKFLOW
    assert "continue-on-error" not in WORKFLOW
    assert 'cron: "0 6 * * 1"' in WORKFLOW
    # The weekly run is the audit alone, not a full test and container build.
    assert WORKFLOW.count("if: github.event_name != 'schedule'") == 2
