"""Everything that talks to the local Wazuh manager.

* EventSender writes events to the analysisd queue socket, the same way the
  bundled VirusTotal integration does: "1:<location>:<json>" datagrams.
* RulesetReloader makes analysisd pick up new CDB list contents:
  - analysisd: the "reload-ruleset" command on queue/sockets/analysis
    (Wazuh 4.13 and later; rebuilds rules, decoders and lists in place).
  - api: PUT /manager|cluster/analysisd/reload through the Wazuh API
    (also Wazuh 4.13 and later; the endpoint is not in the 4.12 API).
  - restart: a restart command started a few seconds later in its own
    session, for Wazuh versions before 4.13.
  - auto: analysisd, falling back to restart only when this manager has no
    reload command (Wazuh before 4.13) or analysisd is not running. A reload
    that analysisd refused (for example because another rules file has an
    error) is reported and never turned into a restart: a restart would load
    the same broken file and stop analysisd.
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import os
import shlex
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from .config import LOOPBACK_HOSTS, ReloadSettings
from .constants import EVENT_LOCATION, INTEGRATION_TAG, MAX_EVENT_BYTES
from .errors import ConfigError
from .http import tls_context
from .perms import is_root, is_trusted_root_file

LOG = logging.getLogger("whoisfreaks.wazuh")


def agent_location(agent: Optional[Dict[str, Any]], location: str = EVENT_LOCATION) -> str:
    """Location prefix that ties an event to the agent of the source alert."""
    if not agent or str(agent.get("id", "000")) == "000":
        return location
    loc = f"[{agent.get('id')}] ({agent.get('name', '')}) {agent.get('ip', 'any')}"
    loc = loc.replace("|", "||").replace(":", "|:")
    return f"{loc}->{location}"


def _encoded(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def fit_event(payload: Dict[str, Any], max_bytes: int = MAX_EVENT_BYTES) -> Dict[str, Any]:
    """Shrink an event until it fits in one analysisd datagram.

    Long string values are cut first (longest first), then whole optional
    sub-objects are dropped. The event records that it was trimmed.
    """
    if len(_encoded(payload)) <= max_bytes:
        return payload
    data = json.loads(json.dumps(payload))
    body = data.get(INTEGRATION_TAG, data)
    body["truncated"] = "true"

    def strings(node: Any, path=()):
        if isinstance(node, dict):
            for k, v in node.items():
                yield from strings(v, path + (k,))
        elif isinstance(node, str):
            yield path, node

    for _ in range(200):
        if len(_encoded(data)) <= max_bytes:
            return data
        items = sorted(strings(body), key=lambda kv: len(kv[1]), reverse=True)
        if not items or len(items[0][1]) <= 64:
            break
        path, value = items[0]
        node = body
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value[: max(64, len(value) // 2)] + "..."
    for key in sorted(
        (k for k, v in body.items() if isinstance(v, dict)),
        key=lambda k: len(_encoded(body[k])),
        reverse=True,
    ):
        if len(_encoded(data)) <= max_bytes:
            break
        if key in ("indicator", "source_alert"):
            continue
        body[key] = {"status": "dropped", "reason": "event size limit"}
    return data


class EventSender:
    def __init__(self, socket_path: str, enabled: bool = True) -> None:
        self.socket_path = socket_path
        self.enabled = enabled
        self.sent = 0
        self.failed = 0

    def send(self, body: Dict[str, Any], agent: Optional[Dict[str, Any]] = None) -> bool:
        payload = fit_event({"integration": INTEGRATION_TAG, INTEGRATION_TAG: body})
        message = f"1:{agent_location(agent)}:".encode() + _encoded(payload)
        if not self.enabled:
            LOG.info(
                "event (not sent, send_events = no): %s", message[:2000].decode("utf-8", "replace")
            )
            return False
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sock.connect(self.socket_path)
                sock.send(message)
            finally:
                sock.close()
        except OSError as exc:
            self.failed += 1
            LOG.error("cannot write event to %s: %s", self.socket_path, exc.strerror or exc)
            return False
        self.sent += 1
        return True


# Seconds between the end of the feed job and the start of a restart, so the
# job can send its last events and exit before wazuh-modulesd is stopped.
RESTART_DELAY_SECONDS = 5
# Seconds between the two cluster reloads; the cluster syncs files every few
# seconds, and big lists take a while to copy.
CLUSTER_SECOND_RELOAD_SECONDS = 120

# Words in an analysisd answer that mean "this manager has no such command".
UNKNOWN_COMMAND_HINTS = ("unrecognized", "unknown command", "invalid command", "not supported")


@dataclass
class ReloadResult:
    ok: bool
    method: str
    message: str
    # True when this manager cannot reload in place at all (no command, no
    # analysisd), so a restart is the only way and is safe to try.
    unsupported: bool = False


class RulesetReloader:
    """Makes analysisd load new list contents (see the module docstring).

    restart_requester is set in the feed job's unprivileged child: a restart
    is then asked of the root parent (perms.run_split) instead of started.
    """

    def __init__(
        self,
        settings: ReloadSettings,
        analysis_socket: str,
        restart_requester: Optional[Callable[[], None]] = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self.analysis_socket = analysis_socket
        self.restart_requester = restart_requester
        self.sleep = sleep

    def reload(self) -> ReloadResult:
        mode = self.settings.mode
        if mode == "none":
            return ReloadResult(True, "none", "reload disabled; restart or reload Wazuh to apply")
        if mode == "restart":
            return self._restart()
        if mode == "api":
            result = self._api()
            if result.ok and self.settings.api_scope == "cluster":
                # Workers may reload before the cluster has copied the new
                # lists to them. A second reload, after the next sync, makes
                # sure every node runs the new lists.
                self.sleep(CLUSTER_SECOND_RELOAD_SECONDS)
                second = self._api()
                result = ReloadResult(
                    second.ok,
                    "api",
                    f"{result.message}; again after {CLUSTER_SECOND_RELOAD_SECONDS} s "
                    f"for the workers: {second.message}",
                )
            return result
        result = self._analysisd()
        if result.ok or mode == "analysisd":
            return result
        if not result.unsupported:
            result.message += "; the manager was not restarted"
            return result
        LOG.warning("analysisd reload unavailable (%s); falling back to restart", result.message)
        fallback = self._restart()
        fallback.message = f"{result.message}; fallback: {fallback.message}"
        return fallback

    def _analysisd(self) -> ReloadResult:
        request = json.dumps(
            {
                "version": 1,
                "origin": {"module": "whoisfreaks"},
                "command": "reload-ruleset",
            }
        ).encode("utf-8")
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(600)
            try:
                sock.connect(self.analysis_socket)
            except (FileNotFoundError, ConnectionRefusedError) as exc:
                sock.close()
                return ReloadResult(
                    False,
                    "analysisd",
                    f"analysisd is not listening on {self.analysis_socket} ({exc.strerror})",
                    unsupported=True,
                )
            try:
                sock.sendall(struct.pack("<I", len(request)) + request)
                header = _recv_exact(sock, 4, first=True)
                size = struct.unpack("<I", header)[0]
                reply = _recv_exact(sock, size)
            finally:
                sock.close()
        except _NoReply:
            # Managers without the command close the connection unanswered.
            return ReloadResult(
                False,
                "analysisd",
                "analysisd closed the connection without an answer",
                unsupported=True,
            )
        except socket.timeout:
            return ReloadResult(
                False,
                "analysisd",
                "analysisd did not answer within 600 s; it may still be reloading",
            )
        except (OSError, struct.error) as exc:
            return ReloadResult(False, "analysisd", f"analysisd socket error ({exc})")
        text = reply.decode("utf-8", "replace")
        try:
            data = json.loads(text)
        except ValueError:
            # Not JSON (an empty or plain-text answer): this build does not know
            # the command. 4.12 answers in JSON instead; see the hints below.
            return ReloadResult(
                False,
                "analysisd",
                f"this manager has no reload command (answer: {text.strip()[:200]!r})",
                unsupported=True,
            )
        if not isinstance(data, dict):
            return ReloadResult(False, "analysisd", "unexpected reply from analysisd")
        if data.get("error") == 0:
            warnings = data.get("data") or []
            note = f" with warnings: {'; '.join(map(str, warnings))[:500]}" if warnings else ""
            return ReloadResult(True, "analysisd", f"ruleset reloaded{note}")
        detail = str(data.get("data") or data.get("message") or "unknown error")[:500]
        # Only the message field says whether the command exists (4.12:
        # "Unrecognized command"). data holds rule errors, whose text must
        # never turn a refused reload into a restart.
        message = str(data.get("message") or "").lower()
        if any(hint in message for hint in UNKNOWN_COMMAND_HINTS):
            return ReloadResult(
                False,
                "analysisd",
                f"this manager has no reload command ({detail})",
                unsupported=True,
            )
        return ReloadResult(False, "analysisd", f"analysisd refused the reload: {detail}")

    def restart(self) -> ReloadResult:
        """Restart the manager with restart_command (also used by the root parent)."""
        return self._restart()

    def _restart(self) -> ReloadResult:
        cmd = self.settings.restart_command
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return ReloadResult(False, "restart", "restart_command cannot be parsed")
        if not argv or not os.path.isabs(argv[0]):
            return ReloadResult(
                False, "restart", "restart_command must start with an absolute path"
            )
        if self.restart_requester is not None:
            # The root parent checks the command and starts it after this job.
            self.restart_requester()
            return ReloadResult(
                True,
                "restart",
                f"restart requested; it starts {RESTART_DELAY_SECONDS} s after this job ends: "
                f"{' '.join(argv)}",
            )
        return self.start_restart(argv)

    def start_restart(self, argv: List[str]) -> ReloadResult:
        """Start argv a few seconds from now in its own session."""
        if is_root():
            # Root runs only a command that the wazuh user cannot have changed.
            reason = is_trusted_root_file(argv[0], executable=True)
            if reason:
                return ReloadResult(False, "restart", f"restart_command refused: {reason}")
        elif not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
            # Checked here: the delayed shell below would fail later, unseen.
            return ReloadResult(False, "restart", f"restart_command not executable: {argv[0]}")
        try:
            # A new session keeps the restart alive when wazuh-modulesd (our
            # parent) is stopped by it. The short delay lets this job send its
            # last events and exit before the manager goes down.
            subprocess.Popen(
                ["/bin/sh", "-c", 'sleep "$0" && exec "$@"', str(RESTART_DELAY_SECONDS), *argv],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            return ReloadResult(False, "restart", f"cannot start restart command: {exc.strerror}")
        return ReloadResult(
            True, "restart", f"restart starts in {RESTART_DELAY_SECONDS} s: {' '.join(argv)}"
        )

    def _api(self) -> ReloadResult:
        s = self.settings
        try:
            with open(s.api_credentials_file, encoding="utf-8") as fh:
                user, _, password = fh.read().strip().partition(":")
        except OSError:
            return ReloadResult(False, "api", f"cannot read {s.api_credentials_file}")
        if not user or not password:
            return ReloadResult(False, "api", "credentials file must contain user:password")
        parts = urlsplit(s.api_url)
        host = parts.hostname or "127.0.0.1"
        conn: Optional[http.client.HTTPConnection] = None
        try:
            if parts.scheme == "http":
                conn = http.client.HTTPConnection(
                    host, parts.port or 55000, timeout=s.api_timeout_seconds
                )
            else:
                ctx = tls_context(s.api_ca_bundle or None, s.api_verify_tls)
                if s.api_ca_bundle and s.api_verify_tls and host in LOOPBACK_HOSTS:
                    # api_ca_bundle is the API's own self-signed certificate
                    # (api/configuration/ssl/server.crt): the server must hold
                    # its key, which pins it. That certificate does not name
                    # 127.0.0.1, so only the name check is skipped, on loopback.
                    ctx.check_hostname = False
                conn = http.client.HTTPSConnection(
                    host, parts.port or 55000, timeout=s.api_timeout_seconds, context=ctx
                )
            basic = base64.b64encode(f"{user}:{password}".encode()).decode()
            conn.request(
                "POST", "/security/user/authenticate", headers={"Authorization": f"Basic {basic}"}
            )
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                return ReloadResult(False, "api", f"Wazuh API login failed (HTTP {resp.status})")
            token = json.loads(body)["data"]["token"]
            conn.request(
                "PUT",
                f"/{s.api_scope}/analysisd/reload",
                headers={"Authorization": f"Bearer {token}"},
            )
            resp = conn.getresponse()
            body = resp.read()
        except ConfigError as exc:
            return ReloadResult(False, "api", str(exc))
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as exc:
            # TypeError: a login answer that is not the expected JSON object.
            return ReloadResult(False, "api", f"Wazuh API call failed ({type(exc).__name__})")
        finally:
            if conn is not None:
                conn.close()
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        inner = data.get("data")
        failed = inner.get("total_failed_items", 0) if isinstance(inner, dict) else 0
        if resp.status == 200 and not failed:
            return ReloadResult(True, "api", f"PUT /{s.api_scope}/analysisd/reload accepted")
        return ReloadResult(
            False,
            "api",
            f"Wazuh API reload failed (HTTP {resp.status}, "
            f"{data.get('message') or 'see API log'})",
        )


class _NoReply(OSError):
    """analysisd closed the connection before sending any answer."""


def _recv_exact(sock: socket.socket, size: int, first: bool = False) -> bytes:
    """Read exactly size bytes. first marks the answer's header, the only
    place where a closed connection means "no answer at all"."""
    chunks: List[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            if first and not chunks:
                raise _NoReply("connection closed by analysisd without an answer")
            raise OSError("connection closed by analysisd")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
