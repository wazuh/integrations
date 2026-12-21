"""Which user the connector runs as.

Wazuh starts the feed job as root (the command wodle) and the integration as
the wazuh user (integratord). The folders the connector writes to,
var/whoisfreaks, logs/whoisfreaks and etc/lists/whoisfreaks, belong to the
wazuh user: analysisd (also wazuh) must be able to write the compiled .cdb
next to each list. A root process writing in a folder that another user
controls can be tricked by a planted symbolic link into changing any file on
the host, so the connector never does that:

* every command started as root switches to the wazuh user before it opens
  a single file (drop_privileges);
* the feed job, which may have to restart the manager on Wazuh before 4.13,
  runs its work in a child process as the wazuh user. The root parent only
  waits, and when the child asks for a restart, starts it from its own,
  root-owned configuration. It reads nothing the child wrote.
"""

from __future__ import annotations

import os
import signal
import sys
import traceback
from typing import Any, Callable, List, Optional, Tuple

WAZUH_USER = "wazuh"
RESTART_REQUEST = b"restart\n"
# Exit code of a child that failed before it could report anything itself.
EXIT_CHILD_FAILED = 70


def wazuh_ids(user: str = WAZUH_USER) -> Optional[Tuple[int, int]]:
    """uid and gid of the wazuh user, or None when there is no such user."""
    try:
        import pwd

        entry = pwd.getpwnam(user)
    except (KeyError, ImportError):
        return None
    return entry.pw_uid, entry.pw_gid


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def drop_privileges(uid: int, gid: int) -> None:
    """Become uid:gid for good (no supplementary groups, no way back)."""
    os.setgroups([gid])
    os.setgid(gid)
    os.setuid(uid)
    if os.getuid() != uid or os.geteuid() != uid or os.getegid() != gid:
        raise OSError("the switch to the wazuh user did not take effect")
    try:
        os.setuid(0)
    except PermissionError:
        return
    raise OSError("root privileges could be regained after the switch")


def _exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return EXIT_CHILD_FAILED


def _read_all(fd: int) -> bytes:
    chunks: List[bytes] = []
    while True:
        chunk = os.read(fd, 4096)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def run_split(
    work: Callable[[Callable[[], None]], int],
    on_restart: Callable[[], None],
    ids: Tuple[int, int],
    *,
    drop: Callable[[int, int], None] = drop_privileges,
) -> int:
    """Run work in a child process as ids; keep this process only for restarts.

    work receives request_restart(), which tells the parent to call
    on_restart() once the child has exited. A SIGTERM, SIGINT or SIGHUP to
    the parent reaches the child as one SIGTERM, which the feed job turns
    into a clean stop, and the parent then skips the restart: the manager is
    going down anyway. Returns the child's exit code.
    """
    handled = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    read_fd, write_fd = os.pipe()
    sys.stdout.flush()
    sys.stderr.flush()
    # Held back until the parent's handlers are in place: a stop that came
    # right after the fork would otherwise end the parent and leave the
    # child running on its own.
    held = signal.pthread_sigmask(signal.SIG_BLOCK, handled)
    try:
        pid = os.fork()
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:  # child
        code = EXIT_CHILD_FAILED
        try:
            # Ctrl-C and a hang-up reach the whole process group; the parent
            # passes them on as SIGTERM. Ignored here, so the child gets one
            # clean stop instead of a second, different signal mid-cleanup.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
            os.close(read_fd)
            try:
                drop(*ids)
            except OSError as exc:
                sys.stderr.write(f"whoisfreaks: cannot switch to the wazuh user: {exc}\n")
                code = 1
                raise SystemExit(1) from None

            def request_restart() -> None:
                os.write(write_fd, RESTART_REQUEST)

            code = work(request_restart)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        except BaseException:  # noqa: BLE001 - report and exit, never return to the parent's code
            traceback.print_exc()
        finally:
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            finally:
                os._exit(code)

    os.close(write_fd)
    stopped: List[int] = []

    def forward(signum: int, frame: Any) -> None:
        stopped.append(signum)
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    previous = {s: signal.signal(s, forward) for s in handled}
    signal.pthread_sigmask(signal.SIG_SETMASK, held)
    try:
        _, status = os.waitpid(pid, 0)
        requested = _read_all(read_fd)
    finally:
        os.close(read_fd)
        for s, handler in previous.items():
            signal.signal(s, handler)
    if RESTART_REQUEST in requested and not stopped:
        on_restart()
    return _exit_code(status)


def read_trusted_root_file(path: str) -> str:
    """Read a text file that root can trust, or raise OSError saying why not.

    The checks run on the opened file, so swapping the path between the check
    and the read changes nothing: the file must be a regular file owned by
    root that nobody else can write, opened without following a link.
    """
    import stat

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path} is not a regular file")
        if st.st_uid != 0:
            raise OSError(f"{path} is not owned by root")
        if st.st_mode & 0o022:
            raise OSError(f"{path} can be changed by users other than root")
        with os.fdopen(fd, encoding="utf-8", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


def is_trusted_root_file(path: str, *, executable: bool = False) -> Optional[str]:
    """None when root can trust path, else the reason it cannot.

    Trusted means: a regular file reached without symbolic links in its last
    part, owned by root, and writable by nobody else, in a folder that is
    owned by root and writable by nobody else. The wazuh user can then not
    have planted or changed it.
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"{path}: {exc.strerror}"
    import stat

    if stat.S_ISLNK(st.st_mode):
        return f"{path} is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if st.st_uid != 0:
        return f"{path} is not owned by root"
    if st.st_mode & 0o022:
        return f"{path} can be changed by users other than root"
    if executable and not st.st_mode & 0o111:
        return f"{path} is not executable"
    parent = os.path.dirname(os.path.abspath(path))
    try:
        pst = os.stat(parent)
    except OSError as exc:
        return f"{parent}: {exc.strerror}"
    if pst.st_uid != 0 or pst.st_mode & 0o022:
        return f"{parent} can be changed by users other than root"
    return None
