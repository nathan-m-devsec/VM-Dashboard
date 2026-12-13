"""Install locations that are not live software.

Rapid7 reports what is on disk, not what is running, so a vulnerable JAR in a
recycle bin or a backup folder is counted like any other. Those are usually
deletable outright and worth telling apart from a real installation - but the
mistake that matters is the other direction. Calling a live installation stale
sends somebody to delete something that is running, so most of this file is
about what must NOT be flagged.
"""
from __future__ import annotations

import pytest

from app.core.install_location import location_kind, summarise

RECYCLED = (
    r"D:\$RECYCLE.BIN\S-1-5-21-1111111111-2222222222-3333333333-1001\$RWIDMDB"
    r"\DEMO_PIPELINE_NIFI\work\work\nar\extensions\nifi-hadoop-libraries-nar-0.7.0"
    r".nar-unpacked\META-INF\bundled-dependencies\log4j-1.2.17.jar"
)
ARCHIVED = (
    r"D:\demo\ExampleUser\Archive\SampleBackup\DemoPipeline_Ledger\DEMO_PIPELINE_NIFI\work\nar"
    r"\extensions\nifi-hive-nar-0.7.0.nar-unpacked\META-INF\bundled-dependencies"
    r"\log4j-core-2.17.1.jar"
)
LIVE_PATHS = [
    r"D:\acme\DemoApp\DEMO_PIPELINE_NIFI\work\nar\extensions"
    r"\nifi-hive-nar-0.7.0.nar-unpacked\META-INF\bundled-dependencies\log4j-core-2.24.1.jar",
    r"C:\Program Files\Apache Software Foundation\Tomcat 9.0_Tomcat9-8080-LEDGER_API"
    r"\webapps\ledger-api\WEB-INF\lib\log4j-1.2.17.jar",
    r"C:\Program Files (x86)\LogicMonitor\Agent\lib\log4j-1.2.17.jar",
    r"C:\Acme\apps\DemoPipelineNiFi\work\nar\extensions\nifi-amqp-nar-1.11.4.nar-unpacked"
    r"\NAR-INF\bundled-dependencies\commons-text-1.6.jar",
]


# ------------------------------------------------------------ synthetic examples


def test_a_jar_in_a_recycle_bin_is_recycle():
    assert location_kind(RECYCLED) == "recycle"


def test_a_jar_in_a_backup_archive_is_archive():
    assert location_kind(ARCHIVED) == "archive"


@pytest.mark.parametrize("path", LIVE_PATHS)
def test_real_installations_are_live(path):
    """These are what the classifier exists to leave alone. One of them sits on
    the same drive, under the same product folder, as the archived copy above."""
    assert location_kind(path) == "live"


# ------------------------------------------------------ each kind, by segment


@pytest.mark.parametrize("folder", [
    "$RECYCLE.BIN", "$Recycle.Bin", "$recycle.bin", "RECYCLER", "Recycler",
])
def test_recycle_bin_folder_names(folder):
    assert location_kind(rf"E:\{folder}\S-1-5-21-1\x\log4j.jar") == "recycle"


@pytest.mark.parametrize("folder", [
    "archive", "Archive", "ARCHIVES", "backup", "Backups", "bak", "old",
    "previous", "Copy of Tomcat", "copy of",
    "Backup_LEDGER", "backup-2024", "Backup.2024", "Old Versions", "Old_Tomcat",
    "Previous Versions", "Archive_2019",
])
def test_archive_folder_names(folder):
    assert location_kind(rf"D:\apps\{folder}\lib\log4j.jar") == "archive"


@pytest.mark.parametrize("folder", [
    "temp", "Temp", "TMP", "cache", "Cache", "Downloads",
    "Temporary Internet Files",
])
def test_temp_folder_names(folder):
    assert location_kind(rf"C:\Users\svc\AppData\Local\{folder}\x\log4j.jar") == "temp"


def test_a_folder_that_matches_any_level_of_the_path_counts():
    assert location_kind(r"D:\a\b\c\Backup\d\e\f\x.jar") == "archive"
    assert location_kind(r"C:\Windows\Temp\x.jar") == "temp"


# ------------------------------------------------ segments, not substrings


@pytest.mark.parametrize("folder", [
    "Backupsoftware", "Oldham", "Oldsmobile", "Bakery", "Previously",
    "Archiver", "Archived", "Gold", "Threshold", "Folder", "Bold",
    "Templates", "Attempt", "Tmpl", "Cacheflow", "Downloaders",
    "Copy office", "Recyclerworks",
])
def test_a_folder_that_only_contains_or_starts_with_the_word_is_live(folder):
    """The reason these are matched by segment and not by substring. Each name
    contains or begins with a trigger word without being anything of the kind,
    and each false positive tells someone a live installation is deletable."""
    assert location_kind(rf"D:\apps\{folder}\lib\log4j.jar") == "live"


def test_the_prefix_must_be_followed_by_a_separator():
    """Backup_LEDGER is a backup folder; Backupsoftware is a product. Both begin
    with "backup" - only the separator tells them apart."""
    assert location_kind(r"D:\Backup_LEDGER\x.jar") == "archive"
    assert location_kind(r"D:\Backup LEDGER\x.jar") == "archive"
    assert location_kind(r"D:\Backup-LEDGER\x.jar") == "archive"
    assert location_kind(r"D:\Backup.LEDGER\x.jar") == "archive"
    assert location_kind(r"D:\Backupsoftware\x.jar") == "live"
    assert location_kind(r"D:\BackupLEDGER\x.jar") == "live"


def test_temp_names_are_whole_segments_only():
    assert location_kind(r"D:\Temp_files\x.jar") == "live"
    assert location_kind(r"D:\Temp\x.jar") == "temp"


def test_a_drive_letter_or_share_name_never_matches():
    assert location_kind(r"C:\Program Files\App\x.jar") == "live"
    assert location_kind(r"\\backupserver\share\app\x.jar") == "live"


# ---------------------------------------------------- the file is not the folder


def test_a_file_named_backup_in_a_live_folder_is_live():
    """It is the FOLDER that matters. backup.jar is a library that happens to be
    called backup; it is not a backup of anything."""
    assert location_kind(r"C:\Program Files\App\lib\backup.jar") == "live"
    assert location_kind(r"C:\Program Files\App\lib\old.jar") == "live"
    assert location_kind(r"C:\Program Files\App\lib\temp.dll") == "live"
    assert location_kind(r"C:\Program Files\App\lib\$RECYCLE.BIN") == "live"


def test_a_stale_folder_still_condemns_a_file_named_like_anything():
    assert location_kind(r"D:\Backup\lib\backup.jar") == "archive"


def test_a_trailing_separator_makes_the_last_segment_a_folder():
    assert location_kind("D:\\userarea\\Archive\\") == "archive"
    assert location_kind("D:/userarea/Archive/") == "archive"
    assert location_kind("D:\\userarea\\Archive") == "live"


# ------------------------------------------------------- separators and case


def test_forward_slash_paths():
    assert location_kind("D:/$RECYCLE.BIN/S-1-5-21/x/log4j-1.2.17.jar") == "recycle"
    assert location_kind("D:/userarea/JD/Archive/Backup_LEDGER/log4j.jar") == "archive"
    assert location_kind("C:/Users/svc/AppData/Local/Temp/log4j.jar") == "temp"
    assert location_kind("C:/Program Files (x86)/LogicMonitor/Agent/lib/log4j.jar") == "live"


def test_mixed_separators():
    assert location_kind("D:\\userarea/JD\\Archive/Backup_LEDGER\\x.jar") == "archive"
    assert location_kind("D:/$RECYCLE.BIN\\S-1-5-21/x.jar") == "recycle"
    assert location_kind("C:\\Program Files/App\\lib/log4j.jar") == "live"


def test_unc_paths_and_doubled_separators():
    assert location_kind(r"\\fileserver\share\Backups\app\x.jar") == "archive"
    assert location_kind("D:\\\\userarea\\\\Archive\\\\x.jar") == "archive"
    assert location_kind(r"\\fileserver\share\app\x.jar") == "live"


def test_matching_ignores_case():
    assert location_kind(r"d:\$recycle.bin\s-1-5\x.jar") == "recycle"
    assert location_kind(r"D:\USERAREA\JD\ARCHIVE\x.jar") == "archive"
    assert location_kind(r"D:\backup_ledger\x.jar") == "archive"
    assert location_kind(r"C:\WINDOWS\TEMP\x.jar") == "temp"
    assert location_kind(r"C:\PROGRAM FILES\APP\x.jar") == "live"


def test_whitespace_around_a_folder_name_is_ignored():
    assert location_kind("D:\\ Archive \\x.jar") == "archive"


# ------------------------------------------------------------- precedence


def test_recycle_beats_archive():
    assert location_kind(r"D:\$RECYCLE.BIN\S-1-5\Backup\x.jar") == "recycle"


def test_recycle_wins_whichever_way_round_the_folders_nest():
    """A file deleted from inside a backup lands in the bin under the backup's
    drive; a bin inside a backup is just as deleted."""
    assert location_kind(r"D:\Backup\$RECYCLE.BIN\S-1-5\x.jar") == "recycle"


def test_recycle_beats_temp():
    assert location_kind(r"C:\Temp\$RECYCLE.BIN\x.jar") == "recycle"


def test_archive_beats_temp():
    assert location_kind(r"D:\Temp\Archive\x.jar") == "archive"
    assert location_kind(r"D:\Archive\Temp\x.jar") == "archive"


def test_all_three_at_once_is_recycle():
    assert location_kind(r"D:\Temp\Backup\$RECYCLE.BIN\x.jar") == "recycle"


# --------------------------------------------------------- never raises


@pytest.mark.parametrize(
    "value", ["", "   ", None, 123, "\\", "/", "//", "D:", "D:\\", "log4j.jar"]
)
def test_odd_input_does_not_raise_and_is_live(value):
    """Doubt resolves to live: flagging nothing is not a claim, flagging
    something stale is."""
    assert location_kind(value) == "live"


def test_a_path_with_no_separators_is_a_bare_file_name():
    assert location_kind("backup.jar") == "live"
    assert location_kind("Archive") == "live"


# --------------------------------------------------------------- summarise


def test_summarise_counts_each_kind_and_the_stale_total():
    paths = [
        RECYCLED,
        RECYCLED.replace("2805", "2806"),
        ARCHIVED,
        r"C:\Users\svc\AppData\Local\Temp\x.jar",
        *LIVE_PATHS,
    ]
    assert summarise(paths) == {
        "recycle": 2, "archive": 1, "temp": 1, "live": 4, "stale": 4,
    }


def test_stale_is_recycle_plus_archive_plus_temp_and_never_live():
    out = summarise([RECYCLED, ARCHIVED, r"C:\Temp\x.jar", LIVE_PATHS[0]])
    assert out["stale"] == out["recycle"] + out["archive"] + out["temp"] == 3
    assert out["live"] == 1


def test_summarise_of_nothing_is_all_zeros():
    assert summarise([]) == {
        "recycle": 0, "archive": 0, "temp": 0, "live": 0, "stale": 0,
    }


def test_summarise_of_none_is_all_zeros():
    assert summarise(None)["stale"] == 0


def test_every_path_lands_in_exactly_one_kind():
    paths = [RECYCLED, ARCHIVED, "", None, LIVE_PATHS[1], r"C:\Cache\x.jar"]
    out = summarise(paths)
    assert out["recycle"] + out["archive"] + out["temp"] + out["live"] == len(paths)


def test_blank_and_missing_paths_count_as_live_not_stale():
    out = summarise(["", None, "   "])
    assert out["live"] == 3
    assert out["stale"] == 0


def test_all_live_estate_has_nothing_stale():
    out = summarise(LIVE_PATHS)
    assert out == {"recycle": 0, "archive": 0, "temp": 0, "live": 4, "stale": 0}
