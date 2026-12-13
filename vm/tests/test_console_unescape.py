"""
rapid7_console.py -- the console returns proof, titles and install paths
HTML-escaped, because it renders them into its own web UI. Nothing we do with
them is HTML, so an escaped path is simply wrong: it is stored wrong, exported
to CSV wrong, and a path copied out of the dashboard names no real folder.

Observed in practice: paths under D:\\UserArea\\JD\\Backup\\R&D arrived as
"R&amp;D" and reached both the Sweeps drill-down and the Software page that way.

Paths are tested through `proof` because that is the route that actually runs:
_LOOKS_LIKE_PATH only matches UNC paths, so the console's `key` field is almost
never used. That is pinned below rather than fixed, because correcting it
changes which paths appear across two pages.
"""
import rapid7_console


def _paths(proof):
    return rapid7_console._result_paths({"results": [{"key": "", "proof": proof}]})


def test_ampersand_in_a_path_is_a_real_ampersand():
    paths, total = _paths(r"Found D:\UserArea\JD\Backup\R&amp;D\lib\log4j-core-2.17.1.jar")
    assert total == 1
    assert paths[0] == r"D:\UserArea\JD\Backup\R&D\lib\log4j-core-2.17.1.jar"
    assert "&amp;" not in paths[0]


def test_a_path_with_no_entities_is_untouched():
    paths, _ = _paths(r"Found C:\Program Files (x86)\LogicMonitor\Agent\lib\log4j-1.2.17.jar")
    assert paths[0] == r"C:\Program Files (x86)\LogicMonitor\Agent\lib\log4j-1.2.17.jar"


def test_escaped_path_dedupes_against_its_unescaped_twin():
    # The console reports the same install twice, escaped in one result and not
    # in the other. Unescaping happens BEFORE de-duplication, so they collapse
    # into one install rather than being counted as two things to fix.
    res = [{"key": "", "proof": r"at D:\x\R&amp;D\a.jar"},
           {"key": "", "proof": r"at D:\x\R&D\a.jar"}]
    paths, total = rapid7_console._result_paths({"results": res})
    assert total == 1
    assert paths == [r"D:\x\R&D\a.jar"]


def test_strip_unescapes_after_removing_tags():
    # Order matters: unescaping first would turn "&lt;b&gt;" into a tag that the
    # tag-stripper has already run past, leaking markup into a title.
    assert rapid7_console._strip("<p>Tom &amp; Jerry</p>") == "Tom & Jerry"
    assert rapid7_console._strip("&lt;script&gt;alert(1)&lt;/script&gt;") == "<script>alert(1)</script>"


def test_unescape_handles_empty_and_missing():
    assert rapid7_console._unescape("") == ""
    assert rapid7_console._unescape(None) is None
    assert rapid7_console._result_paths({"results": []}) == ([], 0)


def test_a_key_that_is_a_unc_path_is_unescaped_too():
    # The one shape _LOOKS_LIKE_PATH does match, so the key branch is reachable
    # and must unescape as well.
    paths, _ = rapid7_console._result_paths(
        {"results": [{"key": r"\\srv\share\R&amp;D\a.jar"}]})
    assert paths == [r"\\srv\share\R&D\a.jar"]


def test_looks_like_path_accepts_every_real_path_shape():
    """The key is the console's own record of where software is installed, so
    this must recognise the shapes it actually returns. It previously read
    "letter, colon, literal pipe, slash" and matched only backslash-leading
    paths, which sent every Windows and POSIX path off to be guessed at from
    the proof prose instead."""
    rx = rapid7_console._LOOKS_LIKE_PATH
    assert rx.match(r"D:\Acme\x.jar")
    assert rx.match("C:/Program Files/x.jar")
    assert rx.match("/usr/lib/x.jar")
    assert rx.match(r"\\srv\share\x.jar")


def test_looks_like_path_refuses_what_is_not_a_path():
    """`results[].key` is not always a path -- config and protocol findings put
    a setting name or a cipher there, and those must fall through to the proof
    parser rather than being stored as install locations."""
    rx = rapid7_console._LOOKS_LIKE_PATH
    assert not rx.match("C:|weird")
    assert not rx.match("ssl-cipher-suite")
    assert not rx.match("HKLM\\SOFTWARE\\Policies")   # registry, not a filesystem path
    assert not rx.match("relative/path/x.jar")        # no anchor to a root
    assert not rx.match("")


def test_a_windows_key_is_now_used_directly():
    """The point of the fix: a drive-letter key is read as the install location
    instead of being ignored in favour of parsing the prose beside it."""
    paths, total = rapid7_console._result_paths(
        {"results": [{"key": r"D:\Acme\app\lib\log4j-core-2.17.1.jar",
                      "proof": "something else entirely"}]})
    assert total == 1
    assert paths == [r"D:\Acme\app\lib\log4j-core-2.17.1.jar"]
