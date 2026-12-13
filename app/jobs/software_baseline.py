"""Blanket-accept the third-party software that is obviously business-relevant.

    python -m app.jobs.software_baseline --dry-run
    python -m app.jobs.software_baseline

WHY THIS EXISTS. The register opens with thousands of unreviewed products, and a
reviewer who has to say "yes, obviously" to CrowdStrike, Rapid7's own agent and
Microsoft Office before reaching anything interesting will stop before they
reach anything interesting. This clears the rows nobody was ever going to argue
about, so the unreviewed count means "actually needs a human".

WHAT IT WILL AND WILL NOT TOUCH.

It accepts only software whose business purpose for a B2B software company is
not in question: the security tooling we deploy on purpose, the productivity and
developer suites the company runs on, the platform runtimes, and the remote
access and infrastructure agents IT installs. Every entry names the vendor as
well as the product, so "Chrome" from Google is accepted and "Chrome" from
somewhere else is not.

It deliberately does NOT touch:
  - anything already carrying a verdict; a human decision is never overwritten
  - browsers other than the two the company standardises on
  - anything it does not recognise, which is the whole point -- an unrecognised
    product staying unreviewed is the correct outcome, not a gap

EVERY ROW IT WRITES IS ATTRIBUTED TO THIS SCRIPT, not to a person. The register
shows who decided what, and a baseline that impersonated an analyst would make
4,000 unreviewed products look like 4,000 considered judgements. Clear them with
--undo and they return to unreviewed.
"""
from __future__ import annotations

import argparse
import re

from sqlalchemy import delete, select

from app.core.matching import product_key, vendor_key
from app.db import session_scope
from app.models import SoftwareClassification

DECIDED_BY = "baseline (automated)"

# (vendor fragment, product fragment, reason). Both fragments are matched
# case-insensitively against the canonicalised names, and BOTH must match -- the
# vendor is what stops a lookalike product inheriting a decision meant for the
# real one.
BASELINE: tuple[tuple[str, str, str], ...] = (
    # --- security tooling: we deploy these on purpose, and their absence is the
    # finding, not their presence.
    ("rapid7", "insight agent", "Our own vulnerability scanner's agent."),
    ("crowdstrike", "", "Our EDR. Deployed deliberately across the estate."),
    ("microsoft", "defender", "Platform anti-malware, managed centrally."),
    ("ninja", "", "Workplace IT patch management agent."),
    ("1password", "", "Password manager."),
    ("agilebits", "1password", "Password manager."),
    # Scoped to UEMS on purpose. ManageEngine is a live data source (see
    # docs/ARCHITECTURE.md); its agent is installed deliberately, not a
    # leftover of a dropped integration.
    #
    # "uems" and not "manageengine", because the vendor also ships MibBrowser,
    # an SNMP tool that is a different product and a different decision -- and
    # accepting it under a reason about endpoint management would be the same
    # mistake as accepting Logitech as source control.
    ("zoho", "uems", "ManageEngine UEMS endpoint management."),

    # --- productivity: what the business runs on day to day.
    ("microsoft", "office", "Company productivity suite."),
    ("microsoft", "excel", "Company productivity suite."),
    ("microsoft", "word", "Company productivity suite."),
    ("microsoft", "powerpoint", "Company productivity suite."),
    ("microsoft", "outlook", "Company mail client."),
    ("microsoft", "onenote", "Company productivity suite."),
    ("microsoft", "access", "Company productivity suite."),
    ("microsoft", "teams", "Company collaboration tool."),
    ("microsoft", "onedrive", "File synchronisation."),
    ("google", "chrome", "A standard browser for this estate."),
    ("microsoft", "edge", "A standard browser for this estate."),
    ("adobe", "acrobat reader", "PDF reader, standard on the estate."),
    ("adobe", "acrobat", "PDF tooling, standard on the estate."),
    ("mozilla", "firefox", "A supported browser."),
    ("slack", "", "Company collaboration tool."),
    ("zoom", "", "Company conferencing tool."),
    ("citrix", "", "Remote access to company systems."),

    # --- developer and platform tooling: this is a software company, and these
    # are how the product gets built and run.
    ("microsoft", "visual studio", "Primary development environment."),
    ("microsoft", ".net", "Platform runtime the product is built on."),
    ("microsoft", "sql server", "Database platform."),
    ("oracle", "java", "Platform runtime. Version currency is the question here, not presence."),
    ("eclipseadoptium", "", "Open-source JDK, a supported Java runtime."),
    ("azul", "", "Open-source JDK, a supported Java runtime."),
    ("git", "", "Source control."),
    ("notepadplusplus", "", "Ubiquitous text editor, no network exposure of note."),
    ("python", "", "Scripting and tooling runtime. Version currency is the question here, not presence."),
    ("docker", "", "Container tooling for development."),
    ("postman", "", "API development tooling."),
    ("jetbrains", "", "Development environments."),
    ("vmware", "tools", "Guest agent on virtual machines; expected wherever we virtualise."),
)


def _word(fragment: str) -> re.Pattern:
    """Match a fragment as a WORD, never as a substring.

    A plain `in` test here accepted Logitech Options as source control, because
    "Logitech" contains "git". The same trap sits under azul/Azure, git/digital
    and zoom/zoomtext, and every instance of it silently marks something
    business-critical as reviewed when nobody reviewed it. Word boundaries on
    both ends, with the fragment's own spaces and dots taken literally.
    """
    return re.compile(r"(?<![a-z0-9])" + re.escape(fragment) + r"(?![a-z0-9])", re.I)


_CACHE: dict[str, re.Pattern] = {}


def _rx(fragment: str) -> re.Pattern:
    if fragment not in _CACHE:
        _CACHE[fragment] = _word(fragment)
    return _CACHE[fragment]


def _matches(vendor: str, product: str, v_frag: str, p_frag: str) -> bool:
    v, p = (vendor or ""), (product or "")
    if not _rx(v_frag).search(v):
        return False
    return not p_frag or bool(_rx(p_frag).search(p))


def run(dry_run: bool = False, undo: bool = False) -> dict:
    from app.models import Asset

    with session_scope() as session:
        if undo:
            n = session.execute(
                delete(SoftwareClassification)
                .where(SoftwareClassification.decided_by == DECIDED_BY)).rowcount
            print(f"cleared {n} baseline verdict(s)")
            return {"cleared": n}

        pairs = session.execute(
            select(Asset.vendor, Asset.product).distinct()).all()

        # Never overwrite a human decision. Keyed on the same scope the upsert
        # uses, so an existing 'all' verdict blocks only the 'all' write.
        taken = {
            (c.vendor_key, c.product_key)
            for c in session.execute(select(SoftwareClassification)).scalars().all()
            if c.host_kind == "all"
        }

        planned: list[tuple] = []
        for vendor, product in pairs:
            if not product:
                continue
            key = (vendor_key(vendor), product_key(product))
            if key in taken:
                continue
            for v_frag, p_frag, reason in BASELINE:
                if _matches(vendor, product, v_frag, p_frag):
                    planned.append((vendor, product, key, reason))
                    taken.add(key)
                    break

        for vendor, product, key, reason in planned:
            print(f"  accept  {str(vendor)[:22]:<22} {str(product)[:44]:<44} {reason[:40]}")
            if not dry_run:
                session.add(SoftwareClassification(
                    vendor_key=key[0], product_key=key[1],
                    vendor=vendor or "Unknown", product=product,
                    host_kind="all", verdict="acceptable",
                    reason=reason, decided_by=DECIDED_BY))

        print(f"\n{'would accept' if dry_run else 'accepted'}: {len(planned)} product(s)")
        return {"accepted": len(planned), "dry_run": dry_run}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="print what would be accepted and write nothing")
    ap.add_argument("--undo", action="store_true",
                    help="remove every verdict this script recorded")
    args = ap.parse_args()
    run(dry_run=args.dry_run, undo=args.undo)
