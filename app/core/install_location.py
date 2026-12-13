"""Whether an install location is a real installation, or somewhere nobody runs anything.

Rapid7 records the path of every vulnerable component it finds, and it records
what is on disk, not what is in use. A log4j JAR sitting in a recycle bin is
still reported, still counted against the host and still shows as a finding -
but nothing can load it, so it is not an exposure. The same goes for a copy
inside a backup or archive folder, and for whatever a browser left in a cache
or a downloads directory.

Those locations inflate the vulnerability count and are usually the fastest
thing to clear: emptying a recycle bin or removing an old backup closes the
finding outright, with no patch and no change window. Telling them apart from a
live installation is what lets the dashboard put the cheap wins first instead
of burying them among findings that genuinely need an upgrade.

This module only CLASSIFIES. It never says a thing may be deleted - it says the
scanner's evidence points somewhere that is not live software, and a person
decides what to do about it.
"""
from __future__ import annotations

import re

RECYCLE = "recycle"
ARCHIVE = "archive"
TEMP = "temp"
LIVE = "live"

KINDS = (RECYCLE, ARCHIVE, TEMP, LIVE)

# Windows paths arrive with backslashes from the console and with forward
# slashes from exports and anything typed by hand, sometimes both in one path.
# A run of separators is one separator: UNC paths start with two.
_SEPARATORS = re.compile(r"[\\/]+")

# Every rule below is matched against ONE whole path segment, never against the
# path as a string. A substring search is the obvious way to write this and it
# is wrong: "old" is inside Gold and Threshold, "bak" inside Bakery, "temp"
# inside Templates and "cache" inside plenty of product names. Each of those
# would mark a live installation as stale, and the whole point of this module is
# that a live installation must never be told it is deletable. Wrongly calling
# something stale is far worse than missing one - somebody acts on it.
#
# Compiled here and matched with fullmatch, so a rule cannot quietly turn back
# into a substring search.
RECYCLE_SEGMENT = re.compile(r"\$recycle\.bin|recycler", re.I)

# A prefix has to be the whole segment, or be followed by a separator.
#
# The estate really does name folders "Backup_LEDGER" - the word, then what was
# backed up - so a rule that only accepted the bare word would miss the actual
# example. But plain startswith() is the opposite mistake: "Backupsoftware" and
# "Oldham" start with the same letters as "backup" and "old" without being
# anything of the kind. The separator (_ - space .) is what distinguishes a
# label from a word that happens to begin the same way. Do not simplify this to
# a prefix test.
ARCHIVE_SEGMENT = re.compile(
    r"(?:archives?|backups?|bak|old|previous|copy of)(?:[_\-\s.].*)?", re.I
)

# Whole segment only. A prefix rule here would need the same separator care as
# above and buys nothing: real temp and cache folders carry these exact names.
TEMP_SEGMENT = re.compile(
    r"temp|tmp|cache|downloads|temporary internet files", re.I
)

# In precedence order, which is the order of how sure we are that the file is
# not part of running software. A deleted file is certain. A backup copy is
# almost as certain. A cache folder is the softest claim - an application can
# keep working files in one - so it only wins when nothing stronger applies.
# A path inside both a recycle bin and a backup folder is therefore "recycle":
# it has been deleted from the backup, which is the more specific fact.
_RULES = (
    (RECYCLE, RECYCLE_SEGMENT),
    (ARCHIVE, ARCHIVE_SEGMENT),
    (TEMP, TEMP_SEGMENT),
)


def location_kind(path: str) -> str:
    """Classify ONE install path as 'recycle', 'archive', 'temp' or 'live'.

    'live' is the default and the fallback: anything that does not clearly
    match a stale location, including an empty or missing path, is treated as a
    real installation. Flagging something stale is a claim; flagging nothing is
    not, so doubt always resolves to live.

    Only the FOLDERS in the path are examined. The last segment is the file,
    and a file named backup.jar in a live directory is a library called backup,
    not a backup - it is where the file sits that says whether it is running.
    A path ending in a separator names a folder, so its final folder counts.
    """
    if not isinstance(path, str):
        return LIVE

    folders = [seg.strip() for seg in _SEPARATORS.split(path)[:-1]]
    for kind, rule in _RULES:
        if any(rule.fullmatch(seg) for seg in folders):
            return kind
    return LIVE


def summarise(paths: list[str]) -> dict:
    """Count paths per kind, plus a 'stale' total of recycle + archive + temp.

    Every path lands in exactly one kind, blank or missing ones as 'live', so
    the four kinds always add up to the number of paths passed in. 'stale' is
    the figure the dashboard leads with: the findings that may clear without a
    patch.
    """
    counts = dict.fromkeys(KINDS, 0)
    for path in paths or ():
        counts[location_kind(path)] += 1
    counts["stale"] = counts[RECYCLE] + counts[ARCHIVE] + counts[TEMP]
    return counts
