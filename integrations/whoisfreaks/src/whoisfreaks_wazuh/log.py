"""Logging setup shared by the feed job, the integration and the CLI."""

from __future__ import annotations

import logging
import logging.handlers
import os
import re
import sys
from typing import List, Optional

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
# Control characters other than the newlines of a traceback: a value from an
# alert or an API answer must not be able to start a fake log line.
_CONTROL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]")

_SECRETS: List[str] = []


def register_secret(secret: Optional[str]) -> None:
    if secret and len(secret) >= 6 and secret not in _SECRETS:
        _SECRETS.append(secret)


def redact(text: str) -> str:
    for secret in _SECRETS:
        text = text.replace(secret, "<redacted>")
    return text


class SafeFormatter(logging.Formatter):
    """Formats a record, then removes secrets and control characters.

    Working on the finished text also covers tracebacks and exception
    messages, which a filter on the message alone never sees. A newline
    inside the message itself is shown as "\\n", so one record stays one
    line; tracebacks keep their line breaks.
    """

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage().replace("\r", "\\r").replace("\n", "\\n")
        saved = record.msg, record.args
        record.msg, record.args = message, ()
        try:
            text = super().format(record)
        finally:
            record.msg, record.args = saved
        return _CONTROL_RE.sub("?", redact(text))


def setup_logging(
    log_dir: str, filename: str, level: str = "INFO", *, stderr: bool = True
) -> Optional[str]:
    """Log to <log_dir>/<filename> (rotated) and optionally stderr.

    Returns the log file path, or None when the directory is not writable
    (the job still runs and logs to stderr).
    """
    root = logging.getLogger("whoisfreaks")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.propagate = False
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = SafeFormatter(FORMAT)
    path: Optional[str] = os.path.join(log_dir, filename)
    try:
        os.makedirs(log_dir, exist_ok=True)
        to_file = logging.handlers.RotatingFileHandler(
            os.path.join(log_dir, filename),
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        to_file.setFormatter(formatter)
        root.addHandler(to_file)
    except OSError:
        path = None
    if stderr or path is None:
        err = logging.StreamHandler(sys.stderr)
        err.setFormatter(formatter)
        root.addHandler(err)
    return path
