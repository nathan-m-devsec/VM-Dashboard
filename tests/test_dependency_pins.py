"""Dependencies are pinned and patched.

The image installs requirements.lock with --require-hashes, so every build gets
the same tested versions and a tampered download fails. These keep the lock in
step with requirements.txt and hold the floors that close known advisories,
including the bundled jsPDF, which no package manager watches.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQS = (ROOT / "requirements.txt").read_text(encoding="utf-8")
LOCK = (ROOT / "requirements.lock").read_text(encoding="utf-8")
VENDOR = ROOT / "vm" / "vendor"


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins() -> dict[str, str]:
    return {_norm(m[1]): m[2] for m in re.finditer(r"^([A-Za-z0-9_.-]+)==(\S+)", LOCK, re.M)}


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def test_every_requirement_is_pinned_in_the_lock():
    wanted = {_norm(m[1]) for m in re.finditer(r"^([A-Za-z0-9_.-]+)", REQS, re.M)}
    assert wanted, "no requirements parsed"
    missing = wanted - set(_pins())
    assert not missing, f"in requirements.txt but not the lock: {sorted(missing)}"


def test_every_pin_is_exact_and_hashed():
    entries = re.split(r"\n(?=[A-Za-z0-9])", LOCK.split("\n\n", 1)[-1].strip())
    for entry in entries:
        assert "==" in entry.split("\\")[0], entry[:80]
        assert "--hash=sha256:" in entry, f"no hash for {entry.split()[0]}"


def test_the_image_installs_the_lock_with_hash_checking():
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "--require-hashes -r requirements.lock" in docker
    assert "-r requirements.txt" not in docker


def test_python_floors_that_close_advisories():
    pins = _pins()
    for name, floor in {"urllib3": "2.8.0", "werkzeug": "3.1.9", "certifi": "2026.10.18"}.items():
        assert _version(pins[name]) >= _version(floor), (name, pins[name])


def _banner_version(path: Path, pattern: str) -> tuple[int, ...]:
    m = re.search(pattern, path.read_text(encoding="utf-8")[:600])
    assert m, f"no version banner in {path.name}"
    return _version(m[1])


def test_bundled_jspdf_is_past_its_advisories():
    # 4.2.1 is the first release clear of all twelve advisories against 2.5.2
    # (GHSA-wfv2-pwc8-crg5 and GHSA-7x6v-j9x4-qf24 the last fixed).
    assert _banner_version(VENDOR / "jspdf.umd.min.js", r"Version (\d+\.\d+\.\d+)") >= (4, 2, 1)


def test_bundled_autotable_supports_that_jspdf():
    # 3.x declares jspdf ^2 only; 5.x accepts ^2 || ^3 || ^4.
    assert _banner_version(VENDOR / "jspdf.plugin.autotable.min.js",
                           r"AutoTable plugin v(\d+\.\d+\.\d+)") >= (5, 0, 0)
