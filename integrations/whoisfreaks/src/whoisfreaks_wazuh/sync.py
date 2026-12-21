"""Feed sync job: WhoisFreaks stream feeds -> Wazuh CDB lists.

One run (started daily by the Wazuh command wodle, or by hand):

1. Take the run lock, load state, read GET /v3.4/status.
2. For every enabled feed, plan which days to download (see stream.plan_days).
3. Download each day page by page. After every page the rows are on disk and
   the checkpoint (offset and file sizes) is saved, so a crash, a timeout or
   a killed job resumes at the interrupted page on the next run.
4. Sort the finished day, rebuild the feed's CDB list from the newest
   keep_days days, and replace the list only when its content changed.
5. Ask analysisd to reload the ruleset if any list changed.
6. Report every feed's outcome to Wazuh as an event, so problems such as a
   feed missing from the subscription show up as alerts instead of crashes.

A feed the plan does not cover (403 or 413) is skipped with a warning and
the other feeds still run. An invalid API key stops the run, since every
later call would fail the same way.
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Callable, Dict, List, Optional

from .config import Config, FeedSettings
from .constants import (
    DOCUMENTED_MAX_PAGE_SIZE,
    FEED_ORDER,
    FEEDS,
    KIND_NRD,
    KIND_THREAT,
    FeedSpec,
    list_relative_path,
)
from .exclude import Exclusions, exclude_path, load_exclusions
from .errors import (
    AccessDeniedError,
    AuthError,
    LocalWriteError,
    NotFoundError,
    PlanError,
    RecordNotFoundError,
    RequestError,
    ResponseFormatError,
    TransientError,
    WhoisFreaksError,
)
from .http import HttpClient, RetryPolicy
from .state import RunLock, StateStore, utc_now
from .storage import (
    DayFiles,
    PageWriter,
    external_sort_unique,
    file_size,
    list_has_entries,
    normalize_confidence,
    normalize_domain,
    remove_quietly,
    write_cdb_list,
)
from .stream import FeedReader, FeedWindow, feed_window, fetch_status, plan_days
from .wazuh import EventSender, ReloadResult, RulesetReloader

KEY_REJECTED_MESSAGE = (
    "the feed answered 401 record not found and the usage endpoint confirmed that "
    "the API key is invalid; the checkpoint is kept"
)

LOG = logging.getLogger("whoisfreaks.feeds")
# The largest feed is about 9 million rows a day: 90 pages of 100,000. Far
# more than that means the server is not moving through the data. The page
# limit grows for small page sizes, so it always allows 100 million rows.
MAX_PAGES_PER_DAY = 100000
MAX_ROWS_PER_DAY = 100_000_000


def page_limit(page_size: int) -> int:
    """Pages one day may take before the download is treated as a loop."""
    return max(MAX_PAGES_PER_DAY, MAX_ROWS_PER_DAY // max(page_size, 1))


@dataclass
class FeedOutcome:
    feed: str
    status: str = "up_to_date"
    days: List[str] = field(default_factory=list)
    rows: int = 0
    domains: int = 0
    invalid_rows: int = 0
    pages: int = 0
    seconds: float = 0.0
    list_entries: Optional[int] = None
    list_changed: bool = False
    list_excluded: int = 0
    message: str = ""
    code: str = ""
    http_status: Optional[int] = None
    window: str = ""

    def event(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "event": "feed_sync",
            "feed": self.feed,
            "status": self.status,
            "message": self.message,
            "list": list_relative_path(self.feed),
        }
        if self.days:
            body["feed_dates"] = ", ".join(self.days)
            body["feed_date"] = self.days[-1]
            body["rows"] = self.rows
            body["domains"] = self.domains
            body["invalid_rows"] = self.invalid_rows
            body["pages"] = self.pages
            body["duration_seconds"] = round(self.seconds, 1)
        if self.list_entries is not None:
            body["list_entries"] = self.list_entries
            body["list_changed"] = "true" if self.list_changed else "false"
            body["list_excluded"] = self.list_excluded
        if self.code:
            body["error_code"] = self.code
        if self.http_status:
            body["http_status"] = self.http_status
        if self.window:
            body["available_window"] = self.window
        return body


@dataclass
class RunReport:
    outcomes: List[FeedOutcome] = field(default_factory=list)
    reload: Optional[ReloadResult] = None
    status: str = "success"
    message: str = ""

    @property
    def exit_code(self) -> int:
        if any(o.status == "invalid_api_key" for o in self.outcomes):
            return 3
        if self.status == "error" or any(o.status == "error" for o in self.outcomes):
            return 2
        return 0


class FeedSync:
    def __init__(
        self,
        cfg: Config,
        http: Optional[HttpClient],
        sender: EventSender,
        reloader: RulesetReloader,
        *,
        sleep: Callable[[float], None] = time.sleep,
        key_check: Optional[Callable[[], Optional[bool]]] = None,
    ) -> None:
        self.cfg = cfg
        self.http = http
        self.sender = sender
        self.reloader = reloader
        self.sleep = sleep
        # Confirms the API key when a feed answer is ambiguous: True accepted,
        # False rejected, None unknown. See _key_rejected().
        self.key_check = key_check
        self._key_verdict: Optional[bool] = None
        self._key_checked = False
        self._exclusions: Optional[Exclusions] = None
        self.state = StateStore(cfg.wazuh.state_dir)
        self.retry = RetryPolicy(
            cfg.api.max_retries, cfg.api.backoff_base_seconds, cfg.api.backoff_max_seconds, sleep
        )

    # paths -------------------------------------------------------------

    def _client(self) -> HttpClient:
        """The HTTP client; rebuild-lists and reset work without one."""
        if self.http is None:
            raise RuntimeError("this FeedSync was made without an HTTP client")
        return self.http

    def feed_dir(self, name: str) -> str:
        return os.path.join(self.cfg.wazuh.state_dir, "feeds", name)

    def list_path(self, name: str) -> str:
        return os.path.join(self.cfg.wazuh.lists_dir, name)

    def exclusions(self) -> Exclusions:
        """Names kept out of the lists, read once per run."""
        if self._exclusions is None:
            self._exclusions = load_exclusions(
                exclude_path(self.cfg), defaults=self.cfg.feeds.default_exclusions
            )
        return self._exclusions

    # public entry point --------------------------------------------------

    def run(
        self,
        only: Optional[List[str]] = None,
        date_override: Optional[date] = None,
        reload: bool = True,
    ) -> RunReport:
        report = RunReport()
        started = time.monotonic()
        with RunLock(self.cfg.wazuh.state_dir):
            self.state.load()
            self._remove_leftovers()
            any_changed = self._ensure_lists_exist()
            try:
                status = fetch_status(self._client())
            except WhoisFreaksError as exc:
                report.status = "error"
                report.message = f"cannot read feed status: {exc}"
                LOG.error(report.message)
                # A reload that failed last time does not need the status.
                self._reload_lists(any_changed, reload, report)
                self._send(
                    {
                        "event": "feed_run",
                        "status": "error",
                        "message": report.message,
                        "error_code": exc.code,
                    }
                )
                return report

            abort: Optional[AuthError] = None
            try:
                for name in FEED_ORDER:
                    if only and name not in only:
                        continue
                    fs = self.cfg.feeds.feeds[name]
                    if abort is not None:
                        out = FeedOutcome(
                            name, "skipped", message="not downloaded: the API key was rejected"
                        )
                    elif not (self.cfg.feeds.enabled and fs.enabled):
                        out = self._disabled(name)
                    else:
                        out = self._sync_feed(
                            FEEDS[name], fs, feed_window(status, FEEDS[name]), date_override
                        )
                        if out.status == "invalid_api_key":
                            abort = AuthError(out.message)
                    any_changed |= out.list_changed
                    report.outcomes.append(out)
                    self.state.save()
                    self._send(out.event())
            finally:
                # Also on Ctrl-C, so feeds status shows the interrupted run.
                self.state.save()

            self._reload_lists(any_changed, reload, report)

        failed = [o.feed for o in report.outcomes if o.status in ("error", "invalid_api_key")]
        warned = [
            o.feed
            for o in report.outcomes
            if o.status in ("plan_not_covered", "access_denied", "not_ready", "skipped")
        ]
        if failed:
            report.status = "error" if len(failed) == len(report.outcomes) else "partial"
        elif warned:
            report.status = "partial"
        if report.reload and not report.reload.ok:
            report.status = "partial" if report.status == "success" else report.status
        report.message = f"{len(report.outcomes)} feed(s): " + ", ".join(
            f"{o.feed}={o.status}" for o in report.outcomes
        )
        self._send(
            {
                "event": "feed_run",
                "status": report.status,
                "message": report.message,
                "feeds_failed": ", ".join(failed),
                "feeds_warning": ", ".join(warned),
                "reload": report.reload.message if report.reload else "not needed",
                "duration_seconds": round(time.monotonic() - started, 1),
            }
        )
        LOG.info("feed run finished: %s (%s)", report.status, report.message)
        return report

    def rebuild_all(self, reload: bool = True) -> RunReport:
        """Rebuild every list from the day files on disk (no downloads)."""
        report = RunReport()
        with RunLock(self.cfg.wazuh.state_dir):
            self.state.load()
            self._remove_leftovers()
            changed = self._ensure_lists_exist()
            for name in FEED_ORDER:
                fs = self.cfg.feeds.feeds[name]
                if not (self.cfg.feeds.enabled and fs.enabled):
                    out = self._disabled(name)
                else:
                    out = FeedOutcome(name, "rebuilt")
                    fstate = self.state.feed(name)
                    fstate.pop("list_days", None)
                    pinned = fstate.get("list_anchor")
                    anchor = date.fromisoformat(pinned) if pinned else None
                    self._rebuild_list(FEEDS[name], fs, fstate, out, anchor)
                changed |= out.list_changed
                report.outcomes.append(out)
            self.state.save()
            self._reload_lists(changed, reload, report)
        report.message = ", ".join(f"{o.feed}={o.list_entries}" for o in report.outcomes)
        return report

    def reset_feed(self, name: str) -> None:
        """Forget a feed's checkpoints and downloaded days. The list stays."""
        with RunLock(self.cfg.wazuh.state_dir):
            self.state.load()
            self.state.data["feeds"].pop(name, None)
            remove_quietly(self.feed_dir(name))
            self.state.save()

    def _reload_lists(self, changed: bool, reload: bool, report: RunReport) -> None:
        """Reload analysisd when lists changed or when the last reload failed.

        A failed reload is remembered in state.json (reload_pending) and tried
        again on the next run, even if no list changed by then; otherwise
        analysisd would keep the old lists until the next change, 6 to 24
        hours later, while the run reported success.
        """
        pending = bool(self.state.data.get("reload_pending"))
        if not (changed or pending):
            return
        if not reload:
            if changed:
                # Remembered, so the next run without --no-reload loads them.
                LOG.info("lists changed; reload skipped (--no-reload), the next run reloads")
                self.state.data["reload_pending"] = True
                self.state.save()
            return
        if pending and not changed:
            LOG.info("the last lists reload failed; trying again")
        report.reload = self.reloader.reload()
        if report.reload.ok:
            self.state.data.pop("reload_pending", None)
        else:
            self.state.data["reload_pending"] = True
        self.state.save()
        level = LOG.info if report.reload.ok else LOG.error
        level("lists reload (%s): %s", report.reload.method, report.reload.message)
        self._send(
            {
                "event": "lists_reload",
                "status": "success" if report.reload.ok else "error",
                "method": report.reload.method,
                "message": report.reload.message,
            }
        )

    # feeds -----------------------------------------------------------------

    def _send(self, body: Dict[str, Any]) -> None:
        self.sender.send(body)

    def _remove_leftovers(self) -> None:
        """Delete temporary files that a killed run (kill -9, power cut) left.

        Only names this connector creates are touched: run-*.tmp in the sort
        folder, and .<name>.<random>.tmp next to the state file, the day files
        and the lists. The run lock is held, so no other run is writing them.
        """
        state_dir = self.cfg.wazuh.state_dir
        folders = [
            (os.path.join(state_dir, "tmp"), "run-"),
            (state_dir, ".state-"),
            (self.cfg.wazuh.lists_dir, "."),
        ] + [(self.feed_dir(name), ".") for name in FEED_ORDER]
        removed = freed = 0
        for folder, prefix in folders:
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for entry in entries:
                if not (entry.name.startswith(prefix) and entry.name.endswith(".tmp")):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    continue
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                    os.unlink(entry.path)
                except OSError:
                    continue
                removed += 1
                freed += size
        if removed:
            LOG.info(
                "removed %d temporary file(s) left by an interrupted run (%.1f MB)",
                removed,
                freed / 1048576,
            )

    def _ensure_lists_exist(self) -> bool:
        """Create empty lists so the rules that use them always load."""
        changed = False
        for name in FEED_ORDER:
            path = self.list_path(name)
            # An empty file (left by release 1.0.0 before this fix, or by
            # hand) breaks the dashboard's CDB Lists page; see storage.
            if not os.path.exists(path) or file_size(path) == 0:
                write_cdb_list([], path)
                changed = True
        return changed

    def _disabled(self, name: str) -> FeedOutcome:
        out = FeedOutcome(name, "disabled", message="feed disabled in the configuration")
        if list_has_entries(self.list_path(name)):
            try:
                res = write_cdb_list([], self.list_path(name))
            except (OSError, LocalWriteError) as exc:
                # Reported like any other feed problem; the next feeds still run.
                out.status, out.code = "error", "disk_error"
                out.message += f"; cannot empty the list: {exc}"
                return out
            out.list_changed = res.changed
            out.list_entries = 0
            out.message += "; list emptied"
            self.state.feed(name)["list_days"] = []
        return out

    def _sync_feed(
        self, spec: FeedSpec, fs: FeedSettings, window: FeedWindow, date_override: Optional[date]
    ) -> FeedOutcome:
        out = FeedOutcome(spec.name)
        fstate = self.state.feed(spec.name)
        started = time.monotonic()
        try:
            try:
                self._tidy_finished_days(spec.name, fstate)
            except OSError as exc:
                raise LocalWriteError(exc.filename or self.feed_dir(spec.name), exc) from exc
            self._sync_feed_steps(spec, fs, window, date_override, out, fstate)
        except LocalWriteError as exc:
            out.status, out.code = "error", "disk_error"
            out.message = f"file error: {exc}. The checkpoint is kept."
        except Exception as exc:  # noqa: BLE001 - a bug in one feed must not stop the others
            LOG.exception("%s: unexpected error", spec.name)
            out.status, out.code = "error", "internal_error"
            out.message = (
                f"unexpected error ({type(exc).__name__}: {str(exc)[:200]}); see feeds.log. "
                "The checkpoint is kept."
            )
        except BaseException:
            # Ctrl-C, or SIGTERM when Wazuh stops (cli turns it into
            # SystemExit): record it and let the run end.
            out.status = "error"
            out.message = "the feed job was stopped; the next run resumes from the checkpoint"
            raise
        finally:
            # Written last, so it reports the final result including the list.
            out.seconds = time.monotonic() - started
            fstate["last_run"] = {"at": utc_now(), "status": out.status, "message": out.message}
        return out

    def _sync_feed_steps(
        self,
        spec: FeedSpec,
        fs: FeedSettings,
        window: FeedWindow,
        date_override: Optional[date],
        out: FeedOutcome,
        fstate: Dict[str, Any],
    ) -> None:
        if window.available:
            out.window = f"{window.available_from} to {window.last_update}"
        requested = date_override or (date.fromisoformat(fs.date) if fs.date else None)
        completed = sorted(date.fromisoformat(d) for d in fstate.get("completed_days", []))
        last = fstate.get("last_completed_date")
        plan = plan_days(
            spec,
            window,
            last_completed=date.fromisoformat(last) if last else None,
            completed=completed,
            requested=requested,
            requested_done=None if date_override else fstate.get("requested_date_done"),
            keep_days=fs.keep_days,
            skipped=self._skipped_days(fstate, window, fs.keep_days),
        )
        for note in plan.notes:
            LOG.warning("%s: %s", spec.name, note)
        if plan.notes:
            out.message = "; ".join(plan.notes)
        if not window.available:
            out.status = "not_ready"
            out.message = "the feed status reports Not Available; nothing to download"
            return

        try:
            try:
                self._download_days(spec, fs, plan.days, fstate, out)
            except (NotFoundError, RecordNotFoundError, PlanError) as exc:
                # A date pinned in the configuration that the API refuses
                # (not published, or older than the plan allows) is given up
                # for this run's latest day, as for a date outside the
                # window. A date given with --date is reported instead.
                if plan.anchor is None or date_override is not None:
                    raise
                if isinstance(exc, RecordNotFoundError) and self._key_rejected():
                    raise
                note = (
                    f"requested date {plan.anchor} could not be downloaded ({exc}); "
                    f"using the latest day {window.last_update}"
                )
                LOG.warning("%s: %s", spec.name, note)
                out.message = "; ".join(filter(None, [out.message, note]))
                fstate["requested_date_done"] = plan.requested_handled
                plan = plan_days(
                    spec,
                    window,
                    last_completed=date.fromisoformat(last) if last else None,
                    completed=completed,
                    requested=None,
                    requested_done=None,
                    keep_days=fs.keep_days,
                    skipped=self._skipped_days(fstate, window, fs.keep_days),
                )
                self._download_days(spec, fs, plan.days, fstate, out)
            if plan.requested_handled and not date_override:
                fstate["requested_date_done"] = plan.requested_handled
            out.status = "success" if out.days else "up_to_date"
            if not out.days and not out.message:
                out.message = f"already up to date (latest day {window.last_update})"
        except AuthError as exc:
            out.status, out.code = "invalid_api_key", exc.code
            out.message, out.http_status = str(exc), exc.http_status
        except PlanError as exc:
            out.status, out.code = "plan_not_covered", exc.code
            out.message, out.http_status = str(exc), exc.http_status
        except AccessDeniedError as exc:
            out.status, out.code = "access_denied", exc.code
            out.message, out.http_status = str(exc), exc.http_status
        except (NotFoundError, RecordNotFoundError) as exc:
            if isinstance(exc, RecordNotFoundError) and self._key_rejected():
                out.status, out.code = "invalid_api_key", AuthError.code
                out.message = KEY_REJECTED_MESSAGE
            else:
                out.status, out.code = "not_ready", exc.code
                out.message = f"data for this day is not published yet ({exc})"
            out.http_status = exc.http_status
        except (TransientError, RequestError, WhoisFreaksError) as exc:
            out.status, out.code = "error", exc.code
            out.message = f"{exc}. The checkpoint is kept; the next run resumes from it."
            out.http_status = exc.http_status
        except LocalWriteError as exc:
            out.status, out.code = "error", "disk_error"
            out.message = f"file error: {exc}. The checkpoint is kept."
        except OSError as exc:
            out.status, out.code = "error", "disk_error"
            out.message = f"file error: {exc}. The checkpoint is kept."

        if out.status in ("success", "up_to_date") or out.days:
            try:
                self._rebuild_list(spec, fs, fstate, out, plan.anchor)
            except OSError as exc:
                out.status, out.code = "error", "list_write_failed"
                out.message = f"cannot write the CDB list: {exc}"
        if out.status in ("error", "invalid_api_key"):
            LOG.error("%s: %s", spec.name, out.message)
        elif out.status == "up_to_date":
            LOG.info("%s: %s: %s", spec.name, out.status, out.message)
        elif out.status != "success":
            LOG.warning("%s: %s: %s", spec.name, out.status, out.message)

    def _download_days(
        self,
        spec: FeedSpec,
        fs: FeedSettings,
        days: List[date],
        fstate: Dict[str, Any],
        out: FeedOutcome,
    ) -> None:
        for i, day in enumerate(days):
            self._check_disk()
            try:
                stats = self._download_day(spec, fs, day, fstate)
            except (NotFoundError, RecordNotFoundError) as exc:
                # One unpublished NRD day must not hold back the days after
                # it until it falls out of keep_days. The newest planned day
                # is still reported as not ready.
                if spec.kind != KIND_NRD or i == len(days) - 1:
                    raise
                if isinstance(exc, RecordNotFoundError) and self._key_rejected():
                    raise
                skipped = set(fstate.get("skipped_days", []))
                skipped.add(day.isoformat())
                fstate["skipped_days"] = sorted(skipped)
                fstate.pop("in_progress", None)
                DayFiles(self.feed_dir(spec.name), day).discard()
                note = f"{day} is not published ({exc}); moved on, it is tried again on later runs"
                LOG.warning("%s: %s", spec.name, note)
                out.message = "; ".join(filter(None, [out.message, note]))
                continue
            left = [d for d in fstate.get("skipped_days", []) if d != day.isoformat()]
            if left:
                fstate["skipped_days"] = left
            else:
                fstate.pop("skipped_days", None)
            out.days.append(day.isoformat())
            out.rows += stats["rows"]
            out.domains += stats["domains"]
            out.invalid_rows += stats["invalid"]
            out.pages += stats["pages"]

    @staticmethod
    def _skipped_days(fstate: Dict[str, Any], window: FeedWindow, keep_days: int) -> List[date]:
        """Skipped NRD days still worth another try; older ones are forgotten."""
        days = [date.fromisoformat(d) for d in fstate.get("skipped_days", [])]
        latest = window.last_update
        if latest is not None:
            floor = latest - timedelta(days=max(keep_days, 1) - 1)
            days = [d for d in days if d >= floor]
            if days:
                fstate["skipped_days"] = [d.isoformat() for d in days]
            else:
                fstate.pop("skipped_days", None)
        return days

    def _key_rejected(self) -> bool:
        """True only when the usage endpoint says the API key is invalid.

        The feed endpoints answer a malformed key with 400, but a well-formed
        unknown key (a typo or a revoked key) with 401 "record not found", the
        same answer they give past the end of the data. When that answer is
        ambiguous, one free usage request settles it. The result is kept for
        the rest of the run; an unknown result (no checker, network error) is
        treated as "key accepted".
        """
        if self.key_check is None:
            return False
        if not self._key_checked:
            self._key_checked = True
            try:
                self._key_verdict = self.key_check()
            except Exception as exc:  # never let the check break the run
                LOG.warning("could not confirm the API key: %s", exc)
                self._key_verdict = None
        return self._key_verdict is False

    def _check_disk(self) -> None:
        need = self.cfg.feeds.min_free_disk_mb
        if need <= 0:
            return
        os.makedirs(self.cfg.wazuh.state_dir, exist_ok=True)
        free_mb = shutil.disk_usage(self.cfg.wazuh.state_dir).free // (1024 * 1024)
        if free_mb < need:
            raise WhoisFreaksError(
                f"only {free_mb} MB free in {self.cfg.wazuh.state_dir}; "
                f"min_free_disk_mb is {need}",
                code="low_disk",
            )

    # one day -----------------------------------------------------------------

    def _download_day(
        self, spec: FeedSpec, fs: FeedSettings, day: date, fstate: Dict[str, Any]
    ) -> Dict[str, int]:
        files = DayFiles(self.feed_dir(spec.name), day)
        saved = fstate.get("in_progress")
        saved = saved if isinstance(saved, dict) else {}
        same = (
            saved.get("date") == day.isoformat()
            and saved.get("whois") == fs.whois
            and saved.get("archive") == fs.archive
        )
        if same and (
            file_size(files.part) < saved.get("part_bytes", 0)
            or (fs.archive and file_size(files.archive) < saved.get("archive_bytes", 0))
        ):
            # Resuming would pad the missing bytes with zeros. Start over.
            LOG.warning(
                "%s %s: the saved download is shorter than its checkpoint; "
                "downloading the day again",
                spec.name,
                day,
            )
            files.discard()
            same = False
        prog: Dict[str, Any] = saved
        if not same:
            if saved.get("date") and saved.get("date") != day.isoformat():
                DayFiles(self.feed_dir(spec.name), date.fromisoformat(saved["date"])).discard()
            prog = {
                "date": day.isoformat(),
                "offset": 0,
                "pages": 0,
                "rows": 0,
                "valid": 0,
                "invalid": 0,
                "part_bytes": 0,
                "archive_bytes": 0,
                "last_value": None,
                "whois": fs.whois,
                "archive": fs.archive,
                "started_at": utc_now(),
            }
        else:
            LOG.info(
                "%s %s: resuming at offset %d (%d pages done)",
                spec.name,
                day,
                prog["offset"],
                prog["pages"],
            )
        fstate["in_progress"] = prog
        files.prepare(prog["part_bytes"], prog["archive_bytes"], fs.archive)
        self.state.save()

        reader = FeedReader(self._client(), spec, whois=fs.whois)
        limit = self.cfg.feeds.page_size
        plain = not reader.csv
        last_rows: Optional[int] = None
        last_page: Optional[tuple] = None
        while True:
            page_started = time.monotonic()
            result, writer = self._read_page_with_retry(reader, spec, fs, day, files, prog, limit)
            if result is None:  # page size refused; retry smaller
                limit = DOCUMENTED_MAX_PAGE_SIZE
                continue
            if result.rows == 0:
                # A 401 "record not found" right after a full page may also be a
                # key that stopped working mid-run (the feed endpoints answer an
                # unknown key that way). Keep the checkpoint instead of closing
                # the day.
                if (
                    result.not_found
                    and (last_rows is None or last_rows >= limit)
                    and self._key_rejected()
                ):
                    raise AuthError(KEY_REJECTED_MESSAGE, http_status=401)
                break
            last_rows = result.rows
            if plain and result.rows == 1 and result.first_value == prog["last_value"]:
                # Plain list past the end repeats the previous page's last line.
                files.rewind(prog["part_bytes"], prog["archive_bytes"], fs.archive)
                break
            page = (result.rows, result.first_value, result.last_value)
            pages_allowed = page_limit(limit)
            if page == last_page or prog["pages"] >= pages_allowed:
                # The same page twice means the offset is being ignored (a
                # proxy or cache in between); never loop on it.
                files.rewind(prog["part_bytes"], prog["archive_bytes"], fs.archive)
                raise ResponseFormatError(
                    f"{spec.name} {day}: the feed returned the same page twice or more than "
                    f"{pages_allowed} pages at offset {prog['offset']}; a proxy or cache "
                    "may be ignoring the offset parameter"
                )
            if writer.valid == 0 and result.rows >= 10:
                # A full page without one usable domain is not feed data.
                files.rewind(prog["part_bytes"], prog["archive_bytes"], fs.archive)
                raise ResponseFormatError(
                    f"{spec.name} {day} offset {prog['offset']}: {result.rows} rows and not "
                    "one valid domain; the response is not feed data"
                )
            last_page = page
            # Built first and applied with one update() call: a stop signal
            # (SystemExit from the SIGTERM handler) can then never leave a
            # checkpoint whose offset and byte counts disagree.
            step = {
                "offset": prog["offset"] + result.rows,
                "pages": prog["pages"] + 1,
                "rows": prog["rows"] + result.rows,
                "valid": prog["valid"] + writer.valid,
                "invalid": prog["invalid"] + writer.invalid,
                "last_value": result.last_value,
                "part_bytes": file_size(files.part),
                "archive_bytes": file_size(files.archive) if fs.archive else 0,
                "updated_at": utc_now(),
            }
            prog.update(step)
            self.state.save()
            LOG.info(
                "%s %s: page %d, +%d rows (%d total), offset %d, %.1fs",
                spec.name,
                day,
                prog["pages"],
                result.rows,
                prog["rows"],
                prog["offset"],
                time.monotonic() - page_started,
            )

        domains = external_sort_unique(
            files.part,
            files.final,
            self.cfg.feeds.sort_chunk_lines,
            os.path.join(self.cfg.wazuh.state_dir, "tmp"),
        )
        done = set(fstate.get("completed_days", []))
        done.add(day.isoformat())
        fstate["completed_days"] = sorted(done)
        last = fstate.get("last_completed_date")
        if not last or day.isoformat() > last:
            fstate["last_completed_date"] = day.isoformat()
        fstate.pop("in_progress", None)
        fstate.setdefault("history", [])
        fstate["history"] = (
            fstate["history"]
            + [
                {
                    "date": day.isoformat(),
                    "rows": prog["rows"],
                    "domains": domains,
                    "invalid": prog["invalid"],
                    "pages": prog["pages"],
                    "finished_at": utc_now(),
                }
            ]
        )[-30:]
        self.state.save()
        # The day is recorded as finished before its files are tidied, so a
        # crash from here on never resumes (and overwrites) a finished day.
        self._finish_day_files(files, fs.archive)
        LOG.info(
            "%s %s: done, %d rows, %d unique domains, %d invalid rows",
            spec.name,
            day,
            prog["rows"],
            domains,
            prog["invalid"],
        )
        return {
            "rows": prog["rows"],
            "domains": domains,
            "invalid": prog["invalid"],
            "pages": prog["pages"],
        }

    @staticmethod
    def _finish_day_files(files: DayFiles, archive: bool) -> None:
        if archive and os.path.exists(files.archive):
            os.replace(files.archive, files.final_archive)
        remove_quietly(files.part)
        remove_quietly(files.archive)

    def _tidy_finished_days(self, name: str, fstate: Dict[str, Any]) -> None:
        """Finish file moves that a crash interrupted after a day was recorded."""
        prog = fstate.get("in_progress")
        current = prog.get("date") if isinstance(prog, dict) else None
        for d in fstate.get("completed_days", []):
            if d == current:
                continue
            files = DayFiles(self.feed_dir(name), date.fromisoformat(d))
            if os.path.exists(files.part) or os.path.exists(files.archive):
                LOG.info("%s %s: finishing the files of a completed day", name, d)
                self._finish_day_files(files, True)

    def _read_page_with_retry(
        self,
        reader: FeedReader,
        spec: FeedSpec,
        fs: FeedSettings,
        day: date,
        files: DayFiles,
        prog: Dict[str, Any],
        limit: int,
    ):
        attempt = 0
        value_day = day.isoformat()
        while True:
            writer = PageWriter(files, fs.archive)

            def on_row(row: Dict[str, str]) -> None:
                domain = normalize_domain(row.get(spec.domain_column(), ""))
                if spec.kind == KIND_THREAT:
                    value = normalize_confidence(row.get("confidence", ""))
                else:
                    value = value_day
                record = None
                if fs.archive:
                    record = dict(row)
                    record["feed"] = spec.name
                    record["feed_date"] = value_day
                writer.write(domain, value, record)  # noqa: B023 - used in this iteration only

            try:
                result = reader.read_page(day, prog["offset"], limit, on_row)
                writer.close()
                return result, writer
            except BaseException as exc:
                writer.abort()
                files.rewind(prog["part_bytes"], prog["archive_bytes"], fs.archive)
                if (
                    isinstance(exc, RequestError)
                    and exc.code == "bad_request"
                    and limit > DOCUMENTED_MAX_PAGE_SIZE
                ):
                    LOG.warning(
                        "%s: page size %d refused (%s); using %d",
                        spec.name,
                        limit,
                        exc,
                        DOCUMENTED_MAX_PAGE_SIZE,
                    )
                    return None, writer
                if not isinstance(exc, TransientError) or attempt >= self.retry.max_retries:
                    raise
                wait = self.retry.delay(attempt, exc.retry_after)
                label = f"{spec.name} {day} offset {prog['offset']}"
                # Errors from the page reader already start with this label.
                detail = str(exc).removeprefix(label + ": ")
                LOG.warning(
                    "%s: %s; retry %d/%d in %.1fs",
                    label,
                    detail,
                    attempt + 1,
                    self.retry.max_retries,
                    wait,
                )
                self.sleep(wait)
                attempt += 1

    # lists -----------------------------------------------------------------

    def _rebuild_list(
        self,
        spec: FeedSpec,
        fs: FeedSettings,
        fstate: Dict[str, Any],
        out: FeedOutcome,
        anchor: Optional[date] = None,
    ) -> None:
        """Write the list from the kept days and apply retention.

        The list shows the newest keep_days days. On a run that handled a
        requested date (anchor), it shows that day and the keep_days - 1
        days before it instead, so a pinned date is what the rules match.
        Retention keeps the newest keep_days days plus the anchored ones, so
        the next run without a pinned date moves back to the newest day
        without downloading it again.
        """
        feed_dir = self.feed_dir(spec.name)
        days = sorted(fstate.get("completed_days", []), reverse=True)
        available = [d for d in days if os.path.exists(os.path.join(feed_dir, f"{d}.tsv"))]
        newest = available[: fs.keep_days]
        if anchor is not None:
            pinned = anchor.isoformat()
            list_days = [d for d in available if d <= pinned][: fs.keep_days]
        else:
            list_days = newest
        # Remembered so "feeds rebuild-lists" keeps showing a pinned day.
        fstate["list_anchor"] = anchor.isoformat() if anchor is not None and list_days else None
        retain = set(newest) | set(list_days)
        for d in days:
            if d not in retain:
                remove_quietly(os.path.join(feed_dir, f"{d}.tsv"))
                remove_quietly(os.path.join(feed_dir, f"{d}.jsonl.gz"))
        fstate["completed_days"] = sorted(retain)
        keep = sorted(list_days)
        exclusions = self.exclusions()
        if (
            fstate.get("list_days") == keep
            and fstate.get("list_exclusions") == exclusions.fingerprint
            and os.path.exists(self.list_path(spec.name))
            and not out.days
        ):
            out.list_entries = fstate.get("list_entries")
            out.list_excluded = fstate.get("list_excluded", 0)
            return
        res = write_cdb_list(
            [os.path.join(feed_dir, f"{d}.tsv") for d in keep],
            self.list_path(spec.name),
            exclude=exclusions,
        )
        fstate["list_days"] = keep
        fstate["list_entries"] = res.entries
        fstate["list_excluded"] = res.excluded
        fstate["list_exclusions"] = exclusions.fingerprint
        fstate["list_sha256"] = res.sha256
        out.list_entries = res.entries
        out.list_excluded = res.excluded
        out.list_changed = res.changed
        LOG.info(
            "%s: list %s has %d entries from %s, %d excluded (%s)",
            spec.name,
            res.path,
            res.entries,
            ", ".join(keep) or "no days",
            res.excluded,
            "updated" if res.changed else "unchanged",
        )
