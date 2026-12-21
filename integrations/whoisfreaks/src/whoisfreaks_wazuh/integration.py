"""Entry point for <wazuh>/integrations/custom-whoisfreaks.

integratord calls the script as:

    custom-whoisfreaks <alert file> <api_key> <hook_url> <debug> <options file>
                       <timeout> <retries> [> /dev/null 2>&1]

Empty values keep their position. The script always exits 0 once it has
read the alert, so a WhoisFreaks problem never shows up as an integratord
failure; problems are logged and reported as events instead.

integratord runs one script at a time and does not time it out, so this one
stops itself (an alarm) shortly after max_runtime_seconds, whatever happens.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import ssl
import sys
from typing import Any, List, Optional

from .cache import LookupCache
from .config import (
    apply_options,
    default_wazuh_path,
    load_api_key,
    load_config,
    load_options_file,
)
from .enrich import Enricher
from .errors import ConfigError
from .http import HttpClient, RetryPolicy
from .log import register_secret, setup_logging
from .lookups import LookupClient
from .wazuh import EventSender

LOG = logging.getLogger("whoisfreaks.integration")

EXIT_OK = 0
EXIT_BAD_ARGS = 2
EXIT_BAD_ALERT = 6
# Seconds after max_runtime_seconds before the alarm ends the script.
ALARM_GRACE_SECONDS = 10


class _Overtime(BaseException):
    """Raised by the alarm; a BaseException so no except Exception stops it."""


def _alarm(seconds: float) -> None:
    def ring(signum: int, frame: Any) -> None:
        raise _Overtime()

    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, ring)
        signal.alarm(max(1, int(seconds)))


def _api_key(cfg: Any, from_ossec_conf: Optional[str]) -> str:
    """The key file (or WHOISFREAKS_API_KEY) first, the <api_key> argument second.

    A key in ossec.conf is passed on the command line, where every local
    user can read it in the process list; the key file is readable only by
    root and the wazuh group.
    """
    try:
        key = load_api_key(cfg)
    except ConfigError as exc:
        if not from_ossec_conf:
            raise
        LOG.warning(
            "using <api_key> from ossec.conf because the key file cannot be used (%s); other "
            "local users can see the key in the process list. Put it in %s instead.",
            exc,
            cfg.api.api_key_file,
        )
        return load_api_key(cfg, from_ossec_conf)
    if from_ossec_conf and from_ossec_conf != key:
        LOG.warning(
            "ignoring <api_key> from ossec.conf: the key file %s wins", cfg.api.api_key_file
        )
    return key


def _arg(argv: List[str], index: int) -> str:
    return argv[index].strip() if len(argv) > index else ""


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    alert_path = _arg(argv, 1)
    if not alert_path:
        sys.stderr.write(
            "usage: custom-whoisfreaks <alert file> [api_key] [hook_url] "
            "[debug] [options file]\n"
        )
        return EXIT_BAD_ARGS
    api_key_arg = _arg(argv, 2) or None
    register_secret(api_key_arg)
    debug = any(a == "debug" for a in argv[4:5])
    options_path = next((a for a in argv[4:] if a.endswith(".options")), "")

    try:
        cfg = load_config()
    except ConfigError as exc:
        # integratord throws stderr away, so the error goes to the usual log.
        sys.stderr.write(f"whoisfreaks: {exc}\n")
        try:
            setup_logging(
                os.path.join(default_wazuh_path(), "logs", "whoisfreaks"),
                "integration.log",
                "INFO",
                stderr=False,
            )
            LOG.error("configuration error, alert not enriched: %s", exc)
        except OSError:
            pass
        return EXIT_OK
    setup_logging(
        cfg.wazuh.log_dir,
        "integration.log",
        "DEBUG" if debug else cfg.wazuh.log_level,
        stderr=False,
    )
    try:
        cfg = apply_options(cfg, load_options_file(options_path))
    except ConfigError as exc:
        LOG.error("integration options: %s", exc)
        return EXIT_OK

    try:
        with open(alert_path, encoding="utf-8") as fh:
            alert = json.load(fh)
    except (OSError, ValueError) as exc:
        LOG.error("cannot read alert file %s: %s", alert_path, exc)
        return EXIT_BAD_ALERT
    if not isinstance(alert, dict):
        LOG.error("alert file %s does not hold one alert (a JSON object)", alert_path)
        return EXIT_BAD_ALERT

    _alarm(cfg.integration.max_runtime_seconds + ALARM_GRACE_SECONDS)
    try:
        _enrich(cfg, alert, api_key_arg)
    except _Overtime:
        LOG.error(
            "alert %s: stopped after %.0f s (max_runtime_seconds + %d s)",
            alert.get("id"),
            cfg.integration.max_runtime_seconds + ALARM_GRACE_SECONDS,
            ALARM_GRACE_SECONDS,
        )
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
    return EXIT_OK


def _enrich(cfg: Any, alert: dict, api_key_arg: Optional[str]) -> None:
    client = None
    key_error = ""
    try:
        key = _api_key(cfg, api_key_arg)
        register_secret(key)
        http = HttpClient(
            cfg.api.lookup_base_url,
            api_key=key,
            timeout=cfg.integration.request_timeout_seconds,
            retry=RetryPolicy(
                max_retries=min(2, cfg.api.max_retries), backoff_base=1.0, backoff_max=5.0
            ),
            proxy=cfg.api.proxy or None,
            ca_bundle=cfg.api.ca_bundle or None,
            verify_tls=cfg.api.verify_tls,
            retry_sent_gets=False,
        )
        client = LookupClient(http)
    except (ConfigError, OSError, ssl.SSLError, ValueError) as exc:
        key_error = str(exc)
        LOG.error("lookups disabled for this alert: %s", exc)

    cache = None
    try:
        cache = LookupCache(
            os.path.join(cfg.wazuh.state_dir, "cache.sqlite"),
            cfg.integration.cache_ttl_hours * 3600,
        )
    except Exception as exc:  # noqa: BLE001 - lookups stop without it, feed matches go on
        LOG.error(
            "lookup cache unavailable (%s); no lookups until it works again, "
            "since the credit budget lives in it",
            exc,
        )

    sender = EventSender(cfg.wazuh.queue_socket, cfg.wazuh.send_events)
    try:
        try:
            Enricher(cfg, client, cache, sender, key_error=key_error).run(alert)
        except Exception:  # noqa: BLE001 - never let one alert crash integratord's queue
            LOG.exception("enrichment failed for alert %s", alert.get("id"))
        if cache is not None:
            try:
                removed = cache.maybe_purge()
                if removed:
                    LOG.info("lookup cache: %d expired entries removed", removed)
            except Exception as exc:  # noqa: BLE001 - housekeeping; the alert is done
                LOG.warning("lookup cache cleanup skipped: %s", exc)
    finally:
        if client is not None:
            client.http.close()
        if cache is not None:
            cache.close()
