"""Persistent feed state (checkpoints) and the single-run lock.

state.json is small and rewritten atomically (write, fsync, rename) after
every page, so a crash or a killed job leaves either the old or the new
checkpoint, never a half-written file.
"""

from __future__ import annotations

import errno
import fcntl
import json
import logging
import os
import re
import tempfile
from datetime import date, datetime, timezone
from typing import Any, Dict, Optional

from .errors import AlreadyRunning, ConfigError

STATE_VERSION = 1
LOG = logging.getLogger("whoisfreaks.state")
DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DAY_LIST_KEYS = ("completed_days", "list_days", "skipped_days")
DAY_KEYS = ("last_completed_date", "requested_date_done", "list_anchor")
# Checkpoint counters; the download resumes from them, so each must be a
# whole number of 0 or more.
CHECKPOINT_COUNTS = ("offset", "pages", "rows", "valid", "invalid", "part_bytes", "archive_bytes")


def is_day(value: Any) -> bool:
    """True for a real calendar day written as YYYY-MM-DD, nothing else."""
    if not isinstance(value, str) or not DAY_RE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def clean_feed_state(name: str, fstate: Dict[str, Any]) -> Dict[str, Any]:
    """Drop day values that are not dates. Day values become file names, so
    a damaged or edited state file must never point outside the feed folder.
    """
    for key in DAY_LIST_KEYS:
        days = fstate.get(key)
        if days is None:
            continue
        good = [d for d in days if is_day(d)] if isinstance(days, list) else []
        if not isinstance(days, list) or len(good) != len(days):
            LOG.warning("state: %s.%s had values that are not dates; they were dropped", name, key)
            fstate[key] = good
    for key in DAY_KEYS:
        if key in fstate and fstate[key] is not None and not is_day(fstate[key]):
            LOG.warning("state: %s.%s is not a date; it was dropped", name, key)
            fstate.pop(key)
    prog = fstate.get("in_progress")
    if prog is not None and not (
        isinstance(prog, dict)
        and is_day(prog.get("date"))
        and all(_count(prog.get(k)) for k in CHECKPOINT_COUNTS)
    ):
        LOG.warning("state: %s has a damaged checkpoint; that day starts over", name)
        fstate.pop("in_progress")
    return fstate


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class StateStore:
    def __init__(self, state_dir: str) -> None:
        self.dir = state_dir
        self.path = os.path.join(state_dir, "state.json")
        self.data: Dict[str, Any] = {"version": STATE_VERSION, "feeds": {}}
        self.repair = True

    def load(self, repair: bool = True) -> "StateStore":
        """Read state.json. A damaged file is set aside (repair) or, for
        read-only commands that do not hold the run lock, only reported."""
        self.repair = repair
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return self
        except OSError as exc:
            raise ConfigError(f"state file {self.path} cannot be read ({exc})") from None
        except ValueError as exc:
            self._set_aside(f"it is not valid JSON ({exc})")
            return self
        if not isinstance(data, dict) or not isinstance(data.get("feeds"), dict):
            self._set_aside("it has an unexpected format")
            return self
        if isinstance(data.get("version"), int) and data["version"] > STATE_VERSION:
            LOG.warning(
                "state file %s was written by a newer version of this connector; "
                "fields this version does not know are ignored",
                self.path,
            )
        if not isinstance(data.get("reload_pending"), bool):
            data.pop("reload_pending", None)
        for name, fstate in list(data["feeds"].items()):
            if isinstance(fstate, dict):
                clean_feed_state(name, fstate)
            else:
                data["feeds"].pop(name)
        self.data = data
        return self

    def _set_aside(self, why: str) -> None:
        """Keep a damaged state file for a look later and start from scratch.

        A crash on a full disk can leave an empty state.json. Refusing to run
        would stop the feed job for good while the lists go stale; starting
        over only costs one fresh download of each feed's newest day.
        """
        if not self.repair:
            LOG.warning(
                "state file %s is damaged (%s); the next feed run sets it aside", self.path, why
            )
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        aside = f"{self.path}.corrupt-{stamp}"
        try:
            os.replace(self.path, aside)
        except OSError as exc:
            raise ConfigError(
                f"state file {self.path} is damaged ({why}) and cannot be moved aside "
                f"({exc}). Move it away by hand to start over."
            ) from None
        LOG.warning(
            "state file %s set aside as %s because %s; starting over", self.path, aside, why
        )

    def feed(self, name: str) -> Dict[str, Any]:
        return self.data["feeds"].setdefault(name, {})

    def save(self) -> None:
        os.makedirs(self.dir, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=self.dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            _sync_dir(self.dir)
        except BaseException:
            try:
                os.remove(tmp)
            except FileNotFoundError:
                pass
            raise


def _sync_dir(path: str) -> None:
    """Make a rename in this folder survive a power cut (best effort)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class RunLock:
    """Exclusive, non-blocking lock so two feed jobs never run at once."""

    def __init__(self, state_dir: str, name: str = "feeds.lock") -> None:
        self.path = os.path.join(state_dir, name)
        self._fh: Optional[Any] = None

    def __enter__(self) -> "RunLock":
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._fh = open(self.path, "a+")
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._fh.close()
            self._fh = None
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise AlreadyRunning("another feed sync is still running") from None
            raise
        self._fh.seek(0)
        self._fh.truncate()
        self._fh.write(f"{os.getpid()} {utc_now()}\n")
        self._fh.flush()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._fh is not None:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            self._fh.close()
            self._fh = None
