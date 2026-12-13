"""A newline in a logged request value cannot start a fake log line
(Checkmarx Log_Forging). See logsafe.py."""
import logging

import pytest

import logsafe


@pytest.fixture
def escaping():
    before = logging.getLogRecordFactory()
    logging.setLogRecordFactory(logging.LogRecord)
    logsafe.install()
    yield
    logging.setLogRecordFactory(before)


def test_a_newline_in_an_argument_is_written_as_backslash_n(escaping, caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger("vmdash").info("req path=%s status=%s", "/x\nINFO vmdash fake", 200)
    assert caplog.records[-1].getMessage() == "req path=/x\\nINFO vmdash fake status=200"


def test_a_newline_in_the_message_or_an_object_is_escaped_too(escaping, caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger("vmdash").info("a\r\nb")
        logging.getLogger("vmdash").warning("failed: %s", ValueError("one\ntwo"))
    assert [r.getMessage() for r in caplog.records[-2:]] == ["a\\r\\nb", "failed: one\\ntwo"]


def test_numbers_and_plain_objects_are_left_alone(escaping, caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger("vmdash").info("%d rows, %.1f s, %r", 3, 1.25, ("a", 1))
    assert caplog.records[-1].getMessage() == "3 rows, 1.2 s, ('a', 1)"


def test_an_object_that_cannot_be_printed_never_breaks_the_log_call(escaping):
    class Broken:
        def __str__(self):
            raise RuntimeError("no")

    # Making the record is the part logsafe adds, and it must not raise. (What
    # a handler then does with an unprintable value is logging's own business:
    # a normal one reports it and carries on; pytest's capture re-raises it.)
    broken = Broken()
    record = logging.getLogRecordFactory()("vmdash", logging.INFO, __file__, 1,
                                           "value %s", (broken,), None)
    assert record.args == (broken,)


def test_installing_twice_does_not_stack(escaping):
    factory = logging.getLogRecordFactory()
    logsafe.install()
    assert logging.getLogRecordFactory() is factory


def test_the_server_installs_it():
    import server  # noqa: F401  (importing is what installs it)
    assert getattr(logging.getLogRecordFactory(), "escapes_line_breaks", False)
