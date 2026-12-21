"""Command line tool: <wazuh>/wodles/whoisfreaks/whoisfreaks

    whoisfreaks feeds sync [--feed NAME ...] [--date YYYY-MM-DD] [--no-reload]
    whoisfreaks feeds status [--json]
    whoisfreaks feeds rebuild-lists [--no-reload]
    whoisfreaks feeds reset --feed NAME
    whoisfreaks lookup list [--json]
    whoisfreaks lookup <operation> --<parameter> VALUE ... [--file [PARAM=]PATH] [--summary]
                       [--send]
    whoisfreaks enrich --alert FILE [--options FILE] [--print-only]
    whoisfreaks check [--live]

The Wazuh command wodle runs "feeds sync" once a day. Everything else is for
operators: testing a key, running a lookup by hand, checking an install.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import re
import signal
import sqlite3
import sys
from datetime import date
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .config import (
    Config,
    apply_options,
    default_config_path,
    enabled_feeds,
    load_api_key,
    load_config,
    load_options_file,
    load_trusted_config,
    strict_date,
)
from .constants import CONFIG_ENV, FEED_ORDER, FEEDS, list_relative_path
from .exclude import exclude_path, load_exclusions
from .errors import AlreadyRunning, AuthError, ConfigError, ValidationError, WhoisFreaksError
from .http import HttpClient, RetryPolicy
from .log import register_secret, setup_logging
from .lookups import OPERATIONS, LookupClient, describe_operations
from .perms import drop_privileges, is_root, run_split, wazuh_ids
from .state import StateStore
from .stream import feed_window, fetch_status
from .summaries import Thresholds, summarize
from .sync import FeedSync
from .wazuh import EventSender, ReloadResult, RulesetReloader

EXIT_OK, EXIT_CONFIG, EXIT_PARTIAL, EXIT_AUTH = 0, 1, 2, 3
LOG = logging.getLogger("whoisfreaks.cli")


def _print_json(data: Any) -> None:
    json.dump(data, sys.stdout, indent=2, ensure_ascii=False, default=str)
    sys.stdout.write("\n")


def _key_accepted(cfg: Config, key: Optional[str]) -> Optional[bool]:
    """Ask the free usage endpoint whether the key works: True, False or None (unknown)."""
    try:
        with _http(cfg, cfg.api.lookup_base_url, key, cfg.api.timeout_seconds) as http:
            LookupClient(http).call("account_usage")
        return True
    except AuthError:
        return False
    except WhoisFreaksError as exc:
        LOG.warning("could not confirm the API key with the usage endpoint: %s", exc)
        return None


def _http(
    cfg: Config, base: str, key: Optional[str], timeout: float, *, paid: bool = False
) -> HttpClient:
    """paid: lookups are charged per request, so one that went out and got
    no answer is not sent again."""
    return HttpClient(
        base,
        api_key=key,
        timeout=timeout,
        retry=RetryPolicy(
            cfg.api.max_retries, cfg.api.backoff_base_seconds, cfg.api.backoff_max_seconds
        ),
        proxy=cfg.api.proxy or None,
        ca_bundle=cfg.api.ca_bundle or None,
        verify_tls=cfg.api.verify_tls,
        retry_sent_gets=not paid,
    )


def _key(cfg: Config) -> str:
    key = load_api_key(cfg)
    register_secret(key)
    return key


# feeds -----------------------------------------------------------------------


def _stop_on_sigterm() -> None:
    """Turn SIGTERM into SystemExit, so a stopped feed job still saves its state.

    Wazuh sends SIGTERM to the job when the manager stops or restarts. Without
    this the process ends at once: the checkpoint of the last page is safe,
    but the run's result (feeds status, last_run) would not be written.
    """

    def stop(signum: int, frame: Any) -> None:
        # Once is enough: a second SIGTERM (Wazuh signals the whole process
        # group, and the root parent forwards it too) must not cut the
        # cleanup short.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)


RestartRequester = Optional[Callable[[], None]]


def _feed_sync(
    cfg: Config, args: argparse.Namespace, request_restart: RestartRequester = None
) -> int:
    _stop_on_sigterm()
    key = _key(cfg)
    only = args.feed or None
    if only:
        bad = [f for f in only if f not in FEEDS]
        if bad:
            raise ConfigError(f"unknown feed(s): {', '.join(bad)}. Valid: {', '.join(FEED_ORDER)}")
    override = args.date
    sender = EventSender(cfg.wazuh.queue_socket, cfg.wazuh.send_events and not args.no_events)
    with _http(cfg, cfg.api.feeds_base_url, key, cfg.api.feed_timeout_seconds) as http:
        sync = FeedSync(
            cfg,
            http,
            sender,
            RulesetReloader(cfg.reload, cfg.wazuh.analysis_socket, request_restart),
            key_check=lambda: _key_accepted(cfg, key),
        )
        report = sync.run(only, override, reload=not args.no_reload)
    for o in report.outcomes:
        line = f"{o.feed:<10} {o.status:<17} {o.message}"
        if o.days:
            line += f" [{', '.join(o.days)}: {o.rows} rows, {o.domains} domains]"
        print(line)
    if report.reload:
        print(f"reload: {report.reload.method}: {report.reload.message}")
    _purge_cache(cfg)
    return report.exit_code


def _purge_cache(cfg: Config) -> None:
    """Delete expired lookup results. The daily feed job is the housekeeper."""
    from .cache import LookupCache

    path = os.path.join(cfg.wazuh.state_dir, "cache.sqlite")
    if not os.path.exists(path):
        return
    try:
        cache = LookupCache(path, 0)
        try:
            removed = cache.purge()
        finally:
            cache.close()
        if removed:
            LOG.info("lookup cache: removed %d expired entries", removed)
    except Exception as exc:  # noqa: BLE001 - housekeeping must not fail the job
        LOG.warning("lookup cache cleanup skipped: %s", exc)


def _feed_status(cfg: Config, args: argparse.Namespace) -> int:
    # Read only: the feed job may be running, and only it may repair the file.
    state = StateStore(cfg.wazuh.state_dir).load(repair=False)
    key = None
    try:
        key = _key(cfg)
    except ConfigError:
        pass
    with _http(cfg, cfg.api.feeds_base_url, key, cfg.api.timeout_seconds) as http:
        status = fetch_status(http)
    rows = []
    for name in FEED_ORDER:
        fs = cfg.feeds.feeds[name]
        st = state.data["feeds"].get(name, {})
        w = feed_window(status, FEEDS[name])
        prog = st.get("in_progress") or {}
        rows.append(
            {
                "feed": name,
                "enabled": cfg.feeds.enabled and fs.enabled,
                "available_from": str(w.available_from) if w.available_from else "Not Available",
                "last_update": str(w.last_update) if w.last_update else "Not Available",
                "last_completed_date": st.get("last_completed_date"),
                "days_in_list": ", ".join(st.get("list_days", [])),
                "list_entries": st.get("list_entries"),
                "in_progress": f"{prog.get('date')} offset {prog.get('offset')}" if prog else "",
                "last_run": (st.get("last_run") or {}).get("status"),
                "list": list_relative_path(name),
            }
        )
    if args.json:
        _print_json(rows)
        return EXIT_OK
    print(f"{'feed':<10} {'on':<4} {'window':<25} {'last done':<11} {'entries':>10}  last run")
    for r in rows:
        window = f"{r['available_from']}..{r['last_update']}"
        print(
            f"{r['feed']:<10} {'yes' if r['enabled'] else 'no':<4} {window:<25} "
            f"{r['last_completed_date'] or '-':<11} {str(r['list_entries'] or 0):>10}  "
            f"{r['last_run'] or '-'}{'  (resume: ' + r['in_progress'] + ')' if r['in_progress'] else ''}"
        )
    return EXIT_OK


def _feed_rebuild(
    cfg: Config, args: argparse.Namespace, request_restart: RestartRequester = None
) -> int:
    sender = EventSender(cfg.wazuh.queue_socket, False)
    reloader = RulesetReloader(cfg.reload, cfg.wazuh.analysis_socket, request_restart)
    sync = FeedSync(cfg, None, sender, reloader)
    report = sync.rebuild_all(reload=not args.no_reload)
    for o in report.outcomes:
        print(
            f"{o.feed:<10} {o.status:<9} entries={o.list_entries} "
            f"excluded={o.list_excluded} changed={o.list_changed}"
        )
    if report.reload:
        print(f"reload: {report.reload.method}: {report.reload.message}")
    return EXIT_OK if (report.reload is None or report.reload.ok) else EXIT_PARTIAL


def _feed_reset(cfg: Config, args: argparse.Namespace) -> int:
    if args.feed not in FEEDS:
        raise ConfigError(f"unknown feed {args.feed!r}. Valid: {', '.join(FEED_ORDER)}")
    sync = FeedSync(
        cfg,
        None,
        EventSender("", False),
        RulesetReloader(cfg.reload, cfg.wazuh.analysis_socket),
    )
    sync.reset_feed(args.feed)
    print(f"{args.feed}: checkpoints and downloaded days removed; the next sync starts fresh")
    return EXIT_OK


# lookups -----------------------------------------------------------------------


def _lookup_list(args: argparse.Namespace) -> int:
    ops = describe_operations()
    if args.json:
        _print_json(ops)
        return EXIT_OK
    for op in ops:
        params = []
        for p in op["parameters"]:
            mark = "" if p["required"] else "?"
            params.append(f"{p['name']}{mark}")
        print(
            f"{op['name']:<25} {op['method']:<5} {op['path']:<28} credits {op['credits']:<24} "
            f"{' '.join(params)}"
        )
    print("\n? marks an optional parameter. Limits and allowed values:")
    print("  whoisfreaks lookup list --json, or whoisfreaks lookup <operation> --help")
    return EXIT_OK


def _lookup_run(cfg: Config, args: argparse.Namespace) -> int:
    op = OPERATIONS[args.operation]
    values: Dict[str, Any] = dict(cfg.params_for(op.name))
    for p in op.params:
        given = getattr(args, f"p_{p.name}", None)
        if given is not None:
            values[p.name] = given
    if args.file:
        list_params = [p for p in op.params if p.kind == "list"]
        if not list_params:
            raise ValidationError(f"{op.name} takes no list, --file does not apply")
        # --file PARAM=PATH fills that list parameter; a plain path fills the first one.
        target, path = list_params[0].name, args.file
        name, sep, rest = args.file.partition("=")
        if sep and name in {p.name for p in list_params}:
            target, path = name, rest
        try:
            with open(path, encoding="utf-8") as fh:
                items = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except (OSError, UnicodeDecodeError) as exc:
            raise ValidationError(
                f"--file {path}: {getattr(exc, 'strerror', None) or exc}"
            ) from None
        values[target] = items
    if args.send and str(values.get("format", "json")).lower() != "json":
        raise ValidationError("--send needs a JSON answer; leave out --format xml")
    op.build(values)  # reject bad input before asking for the key or spending a request
    key = _key(cfg)
    with _http(cfg, cfg.api.lookup_base_url, key, cfg.api.timeout_seconds, paid=True) as http:
        result = LookupClient(http).call(op.name, values)
    if result.raw_text is not None:
        sys.stdout.write(result.raw_text + "\n")
        return EXIT_OK
    summary: Dict[str, Any] = {}
    if args.summary or args.send:
        t = Thresholds(
            cfg.integration.newly_registered_days,
            cfg.integration.ip_high_risk_score,
            cfg.integration.ip_medium_risk_score,
        )
        summary = summarize(op.name, result.data, t)
    if args.summary:
        _print_json({"status": result.status, "summary": summary})
    else:
        _print_json(result.data)
    if args.send:
        target = next(
            (str(values.get(n)) for n in (op.domain_param, op.ip_param) if n and values.get(n)), ""
        )
        body = {
            "event": "lookup",
            "operation": op.name,
            "status": "ok",
            "indicator": {
                "type": "ip" if op.ip_param and values.get(op.ip_param) else "domain",
                "value": target,
            },
            op.name: dict(summary or {}, status="ok"),
        }
        sent = EventSender(cfg.wazuh.queue_socket, True).send(body)
        print(
            f"event {'sent to' if sent else 'NOT sent to'} {cfg.wazuh.queue_socket}",
            file=sys.stderr,
        )
    return EXIT_OK


def _enrich(cfg: Config, args: argparse.Namespace) -> int:
    from .cache import LookupCache
    from .enrich import Enricher

    cfg = apply_options(cfg, load_options_file(args.options))
    try:
        with open(args.alert, encoding="utf-8") as fh:
            alert = json.load(fh)
    except OSError as exc:
        raise ValidationError(f"--alert {args.alert}: {exc.strerror or exc}") from None
    except ValueError as exc:
        raise ValidationError(f"--alert {args.alert}: not a JSON alert ({exc})") from None
    if not isinstance(alert, dict):
        raise ValidationError(f"--alert {args.alert}: expected one alert (a JSON object)")
    client = None
    key_error = ""
    try:
        http = _http(
            cfg,
            cfg.api.lookup_base_url,
            _key(cfg),
            cfg.integration.request_timeout_seconds,
            paid=True,
        )
        client = LookupClient(http)
    except ConfigError as exc:
        key_error = str(exc)
    cache = None
    if args.no_cache:
        # The credit budget is kept in the cache; without it this one command
        # runs unmetered (at most max_indicators_per_alert indicators).
        cfg = dataclasses.replace(
            cfg, integration=dataclasses.replace(cfg.integration, max_credits_per_minute=0)
        )
        print("whoisfreaks: --no-cache: the credit budget is not applied", file=sys.stderr)
    else:
        try:
            cache = LookupCache(
                os.path.join(cfg.wazuh.state_dir, "cache.sqlite"),
                cfg.integration.cache_ttl_hours * 3600,
            )
        except (sqlite3.Error, OSError) as exc:
            print(f"whoisfreaks: lookup cache unavailable: {exc}", file=sys.stderr)
    sender = EventSender(cfg.wazuh.queue_socket, cfg.wazuh.send_events and not args.print_only)
    try:
        events = Enricher(cfg, client, cache, sender, key_error=key_error).run(alert)
    finally:
        if client is not None:
            client.http.close()
        if cache is not None:
            cache.close()
    _print_json(events)
    return EXIT_OK


# check -------------------------------------------------------------------------


def _check(cfg: Config, args: argparse.Namespace) -> int:
    problems = 0

    def report(ok: bool, text: str, warn: bool = False) -> None:
        nonlocal problems
        tag = "ok  " if ok else ("warn" if warn else "FAIL")
        if not ok and not warn:
            problems += 1
        print(f"[{tag}] {text}")

    report(True, f"config {cfg.path} loaded (version {__version__})")
    try:
        _key(cfg)
        report(True, "API key found (value not shown)")
    except ConfigError as exc:
        report(False, str(exc))
    report(
        os.path.isdir(cfg.wazuh.state_dir) and os.access(cfg.wazuh.state_dir, os.W_OK),
        f"state directory writable: {cfg.wazuh.state_dir}",
    )
    report(os.path.isdir(cfg.wazuh.lists_dir), f"lists directory exists: {cfg.wazuh.lists_dir}")
    for name in FEED_ORDER:
        path = os.path.join(cfg.wazuh.lists_dir, name)
        report(os.path.exists(path), f"list file present: {list_relative_path(name)}", warn=True)
    report(
        os.path.exists(cfg.wazuh.queue_socket),
        f"analysisd queue socket: {cfg.wazuh.queue_socket}",
        warn=True,
    )
    rules = os.path.join(cfg.wazuh.path, "etc", "rules", "whoisfreaks_rules.xml")
    report(os.path.exists(rules), f"rules installed: {rules}")
    conf = ""
    try:
        with open(cfg.wazuh.ossec_conf, encoding="utf-8") as fh:
            # Commented-out blocks do not count.
            conf = re.sub(r"<!--.*?-->", "", fh.read(), flags=re.S)
        for name in FEED_ORDER:
            report(
                f"<list>{list_relative_path(name)}</list>" in conf,
                f"ossec.conf declares {list_relative_path(name)}",
            )
        report(
            "custom-whoisfreaks" in conf,
            "ossec.conf has the custom-whoisfreaks integration",
            warn=True,
        )
        report("wodles/whoisfreaks/whoisfreaks" in conf, "ossec.conf has the feed wodle", warn=True)
    except OSError:
        report(False, f"cannot read {cfg.wazuh.ossec_conf}", warn=True)
    for text in _check_ownership(cfg):
        report(False, text, warn=True)
    version = _wazuh_version(cfg.wazuh.path)
    if version == "4.14.2" and cfg.reload.mode == "api" and cfg.reload.api_scope == "cluster":
        report(
            False,
            "Wazuh 4.14.2 does not reload the ruleset on workers through the API; "
            "upgrade to 4.14.3 or later, or restart the workers after list changes",
            warn=True,
        )
    cluster_mb = _cluster_list_mb(cfg, conf)
    if cluster_mb is not None:
        report(
            cluster_mb < CLUSTER_WARN_MB,
            f"lists to sync across the cluster: {cluster_mb} MB (the cluster sends "
            f"etc/lists in one archive of at most 1024 MB; warning above {CLUSTER_WARN_MB} MB)",
            warn=True,
        )
    print(f"[info] Wazuh version: {version or 'unknown'}")
    print(f"[info] enabled feeds: {', '.join(enabled_feeds(cfg)) or 'none'}")
    print(f"[info] reload mode: {cfg.reload.mode}")
    if cfg.reload.mode == "api":
        creds = cfg.reload.api_credentials_file
        report(
            bool(creds) and os.access(creds, os.R_OK),
            f"Wazuh API credentials file readable by the feed job: {creds or '(not set)'} "
            "(root:wazuh, mode 640)",
        )
    if cfg.reload.mode == "api" and not cfg.reload.api_verify_tls:
        report(
            False,
            "[reload] api_verify_tls = no: the Wazuh API password is sent to whatever "
            "answers on api_url; set api_ca_bundle = <wazuh>/api/configuration/ssl/server.crt "
            "and api_verify_tls = yes instead",
            warn=True,
        )
    xpath = exclude_path(cfg)
    exclusions = load_exclusions(xpath, defaults=cfg.feeds.default_exclusions)
    print(
        f"[info] names kept out of the lists: {len(exclusions)} "
        f"(defaults {'on' if cfg.feeds.default_exclusions else 'off'}; file {xpath}"
        f"{'' if os.path.exists(xpath) else ', not present'})"
    )

    if args.live:
        try:
            key = _key(cfg)
            with _http(cfg, cfg.api.lookup_base_url, key, cfg.api.timeout_seconds) as http:
                usage = LookupClient(http).call("account_usage").data
            sub = usage.get("apiSubscription") or {}
            credits = usage.get("apiCredits") or {}
            report(
                True,
                f"WhoisFreaks accepted the key: subscription "
                f"{sub.get('subscriptionStatus', 'n/a')}, credits "
                f"{credits.get('servedRequest', '?')}/{credits.get('totalCredits', '?')} used",
            )
        except (ConfigError, WhoisFreaksError) as exc:
            report(False, f"API key test failed: {exc}")
        try:
            with _http(cfg, cfg.api.feeds_base_url, None, cfg.api.timeout_seconds) as http:
                status = fetch_status(http)
            for name in FEED_ORDER:
                w = feed_window(status, FEEDS[name])
                report(
                    w.available, f"feed {name}: {w.available_from} to {w.last_update}", warn=True
                )
        except WhoisFreaksError as exc:
            report(False, f"feed status unavailable: {exc}")
    return EXIT_OK if problems == 0 else EXIT_CONFIG


CLUSTER_WARN_MB = 800


def _wazuh_version(path: str) -> Optional[str]:
    """Version from VERSION.json (Wazuh 4.9 and later), or None."""
    try:
        with open(os.path.join(path, "VERSION.json"), encoding="utf-8") as fh:
            value = json.load(fh).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    # "4.14.11" in VERSION.json; older files wrote "v4.8.2".
    return value.strip().lstrip("vV") if isinstance(value, str) else None


def _cluster_list_mb(cfg: Config, conf: str) -> Optional[int]:
    """Size of etc/lists when this manager is in an enabled cluster, else None."""
    block = re.search(r"<cluster>(.*?)</cluster>", conf, flags=re.S)
    if not block or re.search(r"<disabled>\s*yes\s*</disabled>", block.group(1)):
        return None
    total = 0
    for root, _, files in os.walk(os.path.join(cfg.wazuh.path, "etc", "lists")):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total // (1024 * 1024)


def _check_ownership(cfg: Config) -> List[str]:
    """Connector files this user cannot manage: left by an older release run as root."""
    me = os.geteuid() if hasattr(os, "geteuid") else None
    if me is None or me == 0:
        return []
    found = []
    for folder in (cfg.wazuh.state_dir, cfg.wazuh.lists_dir, cfg.wazuh.log_dir):
        for root, dirs, files in os.walk(folder):
            for name in dirs + files:
                path = os.path.join(root, name)
                try:
                    owner = os.lstat(path).st_uid
                except OSError:
                    continue
                if owner != me:
                    found.append(path)
    if not found:
        return []
    return [
        f"{len(found)} file(s) not owned by this user, for example {found[0]}; "
        "run install.sh again to hand them to the wazuh user"
    ]


# parser --------------------------------------------------------------------------


def _iso_date(text: str) -> date:
    try:
        return strict_date(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date in YYYY-MM-DD form") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whoisfreaks", description="WhoisFreaks connector for Wazuh"
    )
    parser.add_argument(
        "--config", help=f"config file (default {default_config_path()}, or ${CONFIG_ENV})"
    )
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    feeds = sub.add_parser("feeds", help="stream feeds and CDB lists")
    fsub = feeds.add_subparsers(dest="feeds_command", required=True)
    p = fsub.add_parser("sync", help="download new feed days and update the lists")
    p.add_argument(
        "--feed",
        action="append",
        choices=FEED_ORDER,
        help="only this feed (repeatable); default: every enabled feed",
    )
    p.add_argument(
        "--date",
        type=_iso_date,
        help="download this day once (YYYY-MM-DD) if it is in the window",
    )
    p.add_argument("--no-reload", action="store_true", help="do not reload analysisd afterwards")
    p.add_argument("--no-events", action="store_true", help="do not send status events to Wazuh")
    p = fsub.add_parser("status", help="feed windows and local progress")
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p = fsub.add_parser("rebuild-lists", help="rebuild the lists from downloaded days")
    p.add_argument("--no-reload", action="store_true", help="do not reload analysisd afterwards")
    p = fsub.add_parser("reset", help="forget one feed's progress and downloads")
    p.add_argument("--feed", required=True, choices=FEED_ORDER)

    lookup = sub.add_parser("lookup", help="run a WhoisFreaks lookup")
    lsub = lookup.add_subparsers(dest="operation", required=True)
    p = lsub.add_parser("list", help="list operations and their parameters")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    for op in OPERATIONS.values():
        p = lsub.add_parser(
            op.name, help=f"{op.title} ({op.method} {op.path}, credits {op.credits})"
        )
        for prm in op.params:
            hint = prm.help + (f" Choices: {', '.join(prm.choices)}." if prm.choices else "")
            if prm.kind == "list":
                hint += " Comma separated."
            p.add_argument(
                f"--{prm.name}",
                dest=f"p_{prm.name}",
                metavar=prm.kind.upper(),
                help=hint + (" (required)" if prm.required else ""),
            )
        p.add_argument(
            "--file",
            metavar="[PARAM=]PATH",
            help="read a list parameter from a file, one item per line "
            "(PARAM= picks the parameter; default: the first list parameter)",
        )
        p.add_argument("--summary", action="store_true", help="print the Wazuh summary only")
        p.add_argument("--send", action="store_true", help="also send the summary to Wazuh")

    p = sub.add_parser("enrich", help="run the alert enrichment on an alert JSON file")
    p.add_argument("--alert", required=True)
    p.add_argument("--options", help="JSON file with integration options")
    p.add_argument("--print-only", action="store_true", help="print events, do not send them")
    p.add_argument("--no-cache", action="store_true", help="ignore and do not fill the cache")

    p = sub.add_parser("check", help="check the installation")
    p.add_argument("--live", action="store_true", help="also call WhoisFreaks (free endpoints)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Parse the arguments, then run the command as the wazuh user (see perms)."""
    args = build_parser().parse_args(argv)
    ids = wazuh_ids() if is_root() else None
    if ids is None:
        return _run(args)
    if args.command == "feeds" and args.feeds_command in ("sync", "rebuild-lists"):
        return run_split(
            lambda request_restart: _run(args, request_restart),
            lambda: _restart_as_root(args),
            ids,
        )
    try:
        drop_privileges(*ids)
    except OSError as exc:
        print(f"whoisfreaks: cannot switch to the wazuh user: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    return _run(args)


def _restart_as_root(args: argparse.Namespace) -> None:
    """Root parent of the feed job: start the restart its child asked for.

    The command comes from the root-owned config, never from the child.
    """
    try:
        cfg = load_trusted_config(args.config)
    except ConfigError as exc:
        result = ReloadResult(False, "restart", f"restart not started: {exc}")
        queue, enabled = os.path.join(Config().wazuh.path, "queue", "sockets", "queue"), True
    else:
        reloader = RulesetReloader(cfg.reload, cfg.wazuh.analysis_socket)
        result = reloader.restart()
        queue, enabled = cfg.wazuh.queue_socket, cfg.wazuh.send_events
    if result.ok:
        return
    print(f"whoisfreaks: {result.message}", file=sys.stderr)
    enabled = enabled and not getattr(args, "no_events", False)
    EventSender(queue, enabled).send(
        {"event": "lists_reload", "status": "error", "method": "restart", "message": result.message}
    )


def _report_job_failure(cfg: Optional[Config], args: argparse.Namespace, message: str) -> None:
    """Make a failed feed job visible in feeds.log and as a Wazuh alert.

    The wodle runs with ignore_output, so a failure that only reached stderr
    would stop the job on every run while the lists go stale, with nothing
    in Wazuh but an exit code line in ossec.log.
    """
    if not (args.command == "feeds" and args.feeds_command in ("sync", "rebuild-lists")):
        return
    LOG.error("feed run failed: %s", message)
    if cfg is None:
        queue, enabled = os.path.join(Config().wazuh.path, "queue", "sockets", "queue"), True
    else:
        queue, enabled = cfg.wazuh.queue_socket, cfg.wazuh.send_events
    enabled = enabled and not getattr(args, "no_events", False)
    EventSender(queue, enabled).send(
        {"event": "feed_run", "status": "error", "message": message, "error_code": "local_error"}
    )


def _run(args: argparse.Namespace, request_restart: RestartRequester = None) -> int:
    cfg: Optional[Config] = None
    try:
        # A config file named on the command line or in the environment must exist.
        cfg = load_config(args.config, required=bool(args.config or os.environ.get(CONFIG_ENV)))
        level = args.log_level or cfg.wazuh.log_level
        name = "feeds.log" if args.command == "feeds" else "cli.log"
        setup_logging(cfg.wazuh.log_dir, name, level, stderr=True)
        if args.command == "feeds":
            if args.feeds_command == "sync":
                return _feed_sync(cfg, args, request_restart)
            if args.feeds_command == "rebuild-lists":
                return _feed_rebuild(cfg, args, request_restart)
            if args.feeds_command == "status":
                return _feed_status(cfg, args)
            return _feed_reset(cfg, args)
        if args.command == "lookup":
            if args.operation == "list":
                return _lookup_list(args)
            return _lookup_run(cfg, args)
        if args.command == "enrich":
            return _enrich(cfg, args)
        if args.command == "check":
            return _check(cfg, args)
    except AlreadyRunning as exc:
        print(f"whoisfreaks: {exc}; nothing to do", file=sys.stderr)
        return EXIT_OK
    except ValidationError as exc:
        print(f"whoisfreaks: invalid input: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except ConfigError as exc:
        print(f"whoisfreaks: configuration error: {exc}", file=sys.stderr)
        _report_job_failure(cfg, args, f"configuration error: {exc}")
        return EXIT_CONFIG
    except WhoisFreaksError as exc:
        print(f"whoisfreaks: {exc}", file=sys.stderr)
        return EXIT_AUTH if exc.code == "invalid_api_key" else EXIT_PARTIAL
    except KeyboardInterrupt:
        print(
            "whoisfreaks: interrupted; the next run resumes from the last checkpoint",
            file=sys.stderr,
        )
        return 130
    except OSError as exc:
        # A full or read-only disk, a folder this user cannot write.
        print(f"whoisfreaks: local file error: {exc}", file=sys.stderr)
        _report_job_failure(cfg, args, f"local file error: {exc}")
        return EXIT_PARTIAL
    except Exception as exc:
        LOG.exception("unexpected error")
        _report_job_failure(cfg, args, f"unexpected error ({type(exc).__name__}); see feeds.log")
        return EXIT_PARTIAL
    return EXIT_OK
