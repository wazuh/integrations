"""Lookup cache and credit guard for the integration (SQLite, stdlib only).

integratord starts a new process per alert, so state that must survive
between alerts lives in one small SQLite file:

* cache: summarized lookup results keyed by operation and parameters, with
  a TTL. The same domain seen in a thousand alerts costs credits once a day.
* rate: a fixed one-minute window counter shared by all processes, so a
  burst of alerts cannot spend more than max_credits_per_minute credits.
* meta: small shared flags, such as "lookups paused until" after the API
  key was rejected, and when expired entries were last removed.

A damaged database file is moved aside and a new one is created, so one
bad file never stops enrichment for good.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import time
from typing import Any, Dict, Mapping, Optional, Tuple

LOG = logging.getLogger("whoisfreaks.cache")
PURGE_EVERY_SECONDS = 3600.0
OPEN_ATTEMPTS = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    stored_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cache_expires ON cache(expires_at);
CREATE TABLE IF NOT EXISTS rate (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    window_start REAL NOT NULL,
    used INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    name TEXT PRIMARY KEY,
    until REAL NOT NULL,
    value TEXT NOT NULL
);
"""


def cache_key(operation: str, params: Mapping[str, Any]) -> str:
    blob = json.dumps({"op": operation, "params": params}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class LookupCache:
    def __init__(self, path: str, ttl_seconds: float, clock=time.time, sleep=time.sleep) -> None:
        self.path = path
        self.ttl = ttl_seconds
        self.clock = clock
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        for attempt in range(OPEN_ATTEMPTS):
            try:
                self.db = self._open()
                return
            except sqlite3.OperationalError as exc:
                # "database is locked": another alert is setting the file up.
                if "locked" not in str(exc) or attempt + 1 == OPEN_ATTEMPTS:
                    raise
                sleep(0.2 * (attempt + 1))
            except sqlite3.DatabaseError as exc:
                self._move_aside(exc)
                self.db = self._open()
                return

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.executescript(SCHEMA)
            db.execute("SELECT count(*) FROM rate").fetchone()
        except BaseException:
            db.close()
            raise
        return db

    def _move_aside(self, exc: Exception) -> None:
        # The process id keeps two processes that find the damage in the same
        # second from moving each other's files.
        aside = f"{self.path}.damaged-{int(self.clock())}-{os.getpid()}"
        LOG.warning("lookup cache %s is damaged (%s); moved to %s", self.path, exc, aside)
        os.replace(self.path, aside)
        for suffix in ("-wal", "-shm"):
            try:
                os.remove(self.path + suffix)
            except FileNotFoundError:
                pass

    def close(self) -> None:
        self.db.close()

    def get(self, operation: str, params: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        # Entries stored with their own TTL (errors) are read even when the
        # normal TTL is 0; put() never stores anything with a TTL of 0.
        row = self.db.execute(
            "SELECT payload, stored_at FROM cache WHERE key = ? AND expires_at > ?",
            (cache_key(operation, params), self.clock()),
        ).fetchone()
        if not row:
            return None
        try:
            payload = json.loads(row[0])
        except ValueError:
            return None
        payload["cached_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row[1]))
        return payload

    def put(
        self,
        operation: str,
        params: Mapping[str, Any],
        payload: Dict[str, Any],
        ttl: Optional[float] = None,
    ) -> None:
        ttl = self.ttl if ttl is None else ttl
        if ttl <= 0:
            return
        now = self.clock()
        self.db.execute(
            "INSERT OR REPLACE INTO cache(key, operation, stored_at, expires_at, payload) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                cache_key(operation, params),
                operation,
                now,
                now + ttl,
                json.dumps(payload, ensure_ascii=False),
            ),
        )

    def purge(self) -> int:
        cur = self.db.execute("DELETE FROM cache WHERE expires_at <= ?", (self.clock(),))
        return cur.rowcount

    def maybe_purge(self, every: float = PURGE_EVERY_SECONDS) -> Optional[int]:
        """Remove expired entries at most once per `every` seconds, across processes.

        The feed job also purges, but it only runs on the master node; this
        keeps the file small on workers too. Returns the count, or None when
        it was not this call's turn.
        """
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT until FROM meta WHERE name = 'purged'").fetchone()
            due = row is None or now >= row[0] or row[0] - now > every
            if due:
                self.db.execute(
                    "INSERT OR REPLACE INTO meta(name, until, value) VALUES ('purged', ?, '')",
                    (now + every,),
                )
                removed = self.db.execute(
                    "DELETE FROM cache WHERE expires_at <= ?", (now,)
                ).rowcount
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return removed if due else None

    def set_pause(self, seconds: float, reason: str) -> None:
        """Pause all lookups (in every process) for a while, with the reason.

        A pause that already runs longer is kept: an outage pause must not cut
        short the 10 minute pause for used-up credits set by another alert.
        """
        until = self.clock() + seconds
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT until FROM meta WHERE name = 'paused'").fetchone()
            if row is None or row[0] < until:
                self.db.execute(
                    "INSERT OR REPLACE INTO meta(name, until, value) VALUES ('paused', ?, ?)",
                    (until, reason[:500]),
                )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def count_failure(self, window: float) -> int:
        """Count one failed API call; returns how many came within `window` s
        of each other with no answered call in between (see clear_failures)."""
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT until, value FROM meta WHERE name = 'failures'"
            ).fetchone()
            count = 1
            if row is not None and row[0] > now and str(row[1]).isdigit():
                count = int(row[1]) + 1
            self.db.execute(
                "INSERT OR REPLACE INTO meta(name, until, value) VALUES ('failures', ?, ?)",
                (now + window, str(count)),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return count

    def clear_failures(self) -> None:
        self.db.execute("DELETE FROM meta WHERE name = 'failures'")

    def pause(self) -> Optional[Tuple[float, str]]:
        """(until, reason) while lookups are paused, else None."""
        row = self.db.execute("SELECT until, value FROM meta WHERE name = 'paused'").fetchone()
        if row is None or row[0] <= self.clock():
            return None
        return row[0], row[1]

    def take_credits(self, cost: int, per_minute: int) -> bool:
        """Reserve `cost` credits in the current minute. False when they do not fit."""
        if per_minute <= 0:
            return True
        if cost > per_minute:
            return False
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT window_start, used FROM rate WHERE id = 1").fetchone()
            # A clock set back would otherwise keep the old window, and the
            # budget closed, until the clock caught up again.
            if row is None or now - row[0] >= 60 or now < row[0]:
                self.db.execute(
                    "INSERT OR REPLACE INTO rate(id, window_start, used) VALUES (1, ?, ?)",
                    (now, cost),
                )
                allowed = True
            elif row[1] + cost <= per_minute:
                self.db.execute("UPDATE rate SET used = used + ? WHERE id = 1", (cost,))
                allowed = True
            else:
                allowed = False
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return allowed
