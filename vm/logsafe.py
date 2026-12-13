"""Log lines that a caller cannot forge.

Values from a request -- a URL path, a host name, a console URL built from one --
go into log lines as they arrive. A URL-encoded newline (%0a) in one of them
would end the real line and start a fake one: "INFO vmdash req ... status=200"
written by whoever sent the request, not by the server. Checkmarx reported this
as Log_Forging.

Escaping at each call site is easy to forget on the next one, so this does it
once for every logger in the process: CR and LF in a record's message and its
arguments are written as the two characters \\r and \\n when the record is made.
Tracebacks are untouched -- the formatter adds them later, and their newlines
are the server's own.
"""
import logging

# CR and LF, and the other characters a log viewer may take as a new line
# (NEL, U+2028/2029) or as a terminal command (ESC).
_ESCAPE = str.maketrans({"\r": "\\r", "\n": "\\n", "\x85": "\\x85",
                         "\u2028": "\\u2028", "\u2029": "\\u2029", "\x1b": "\\x1b"})


def _clean(value):
    if isinstance(value, str):
        return value.translate(_ESCAPE)
    if value is None or isinstance(value, (int, float)):
        return value
    # An exception or other object is logged by its str(); only replace it when
    # that holds a line break, so %r and friends still see the object otherwise.
    # This runs inside the caller's log call, outside logging's own error
    # handling, so an object whose str() fails is passed on untouched.
    try:
        text = str(value)
    except Exception:
        return value
    if "\n" in text or "\r" in text:
        return text.translate(_ESCAPE)
    return value


def install():
    """Escape CR/LF in every log record made from now on. Safe to call twice."""
    previous = logging.getLogRecordFactory()
    if getattr(previous, "escapes_line_breaks", False):
        return

    def factory(*args, **kwargs):
        record = previous(*args, **kwargs)
        record.msg = _clean(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_clean(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: _clean(v) for k, v in record.args.items()}
        return record

    factory.escapes_line_breaks = True
    logging.setLogRecordFactory(factory)
