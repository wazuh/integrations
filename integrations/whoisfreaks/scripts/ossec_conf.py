#!/usr/bin/env python3
"""Add or remove the WhoisFreaks blocks in ossec.conf. Used by install.sh.

    ossec_conf.py add    <ossec.conf> <snippet.xml> [--no-wodle] [--wazuh-path PATH]
    ossec_conf.py remove <ossec.conf>
    ossec_conf.py check  <ossec.conf>

The text is edited as text, not parsed as XML, because ossec.conf holds
several <ossec_config> roots and comments that a parser would reflow. The
edit is idempotent: running "add" twice changes nothing the second time.

* The <list> lines go inside the first existing <ruleset> block. A second
  <ruleset> block would make analysisd drop the default rule set.
* The <integration> and <wodle> blocks go in their own <ossec_config> block
  at the end, between BEGIN and END markers, so "remove" can find them.

A timestamped backup is written next to ossec.conf before any change (the
oldest, from before the first install, and the newest ones are kept,
KEEP_BACKUPS in all), and the new file replaces the old one atomically with
the same owner and mode. The folder belongs to the wazuh
user, so every file here is created exclusively (never through a link left
in its place) and ossec.conf itself must not be a link. With --wazuh-path,
the /var/ossec paths in the snippet (the wodle command) are rewritten for a
manager installed somewhere else.
"""

from __future__ import annotations

import glob
import os
import re
import stat
import sys
import tempfile
import time

BEGIN = "<!-- WhoisFreaks for Wazuh: BEGIN (managed by install.sh) -->"
END = "<!-- WhoisFreaks for Wazuh: END -->"
LIST_RE = re.compile(r"<list>etc/lists/whoisfreaks/[a-z_]+</list>")
LIST_LINE_RE = re.compile(r"^[ \t]*<list>etc/lists/whoisfreaks/[a-z_]+</list>[ \t]*\n", re.M)
RULESET_END_RE = re.compile(r"</ruleset>")
BLOCK_MARK = "<!-- 2. inside <ossec_config> -->"


WODLE_RE = re.compile(r"\n[ \t]*<!-- Daily feed download.*?</wodle>[ \t]*", re.S)


DEFAULT_WAZUH_PATH = "/var/ossec"
KEEP_BACKUPS = 10
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def read_snippet(path: str, wodle: bool = True, wazuh_path: str = DEFAULT_WAZUH_PATH):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lists = LIST_RE.findall(text)
    if BLOCK_MARK not in text or not lists:
        raise SystemExit(f"{path}: not a WhoisFreaks ossec.conf snippet")
    block = text.split(BLOCK_MARK, 1)[1].strip("\n")
    if not wodle:
        block = WODLE_RE.sub("", block).rstrip()
    wazuh_path = wazuh_path.rstrip("/") or "/"
    if wazuh_path != DEFAULT_WAZUH_PATH:
        block = block.replace(DEFAULT_WAZUH_PATH + "/", wazuh_path.rstrip("/") + "/")
    return lists, block


def add(conf: str, snippet: str, wodle: bool = True, wazuh_path: str = DEFAULT_WAZUH_PATH) -> str:
    lists, block = read_snippet(snippet, wodle, wazuh_path)
    text = _read(conf)
    new = text
    missing = [line for line in lists if line not in new]
    if missing:
        match = RULESET_END_RE.search(new)
        if not match:
            raise SystemExit(f"{conf}: no <ruleset> block found; add the <list> lines by hand")
        indent = "    "
        insert = "".join(f"{indent}{line}\n" for line in missing)
        start = new.rfind("\n", 0, match.start()) + 1
        new = new[:start] + insert + new[start:]
    wanted = f"\n<ossec_config>\n{block}\n</ossec_config>\n"
    if BEGIN not in new:
        if not new.endswith("\n"):
            new += "\n"
        new += f"\n{BEGIN}{wanted}{END}\n"
    elif END in new and new[new.index(BEGIN) + len(BEGIN) : new.index(END)] != wanted:
        # Never overwrite the managed block: it may hold the operator's own
        # changes (interval, filters, options). Say so instead of staying quiet.
        print(
            f"note: the WhoisFreaks block in {conf} differs from {snippet} and was kept "
            "as it is. To take the new one: ossec_conf.py remove, then add again "
            "(both keep a backup), or edit the block by hand.",
            file=sys.stderr,
        )
    return new


def remove(conf: str) -> str:
    text = _read(conf)
    new = LIST_LINE_RE.sub("", text)
    if BEGIN in new and END in new:
        start = new.index(BEGIN)
        end = new.index(END) + len(END)
        if end < len(new) and new[end] == "\n":
            end += 1
        while start > 0 and new[start - 1] == "\n" and (start < 2 or new[start - 2] == "\n"):
            start -= 1
        new = new[:start] + new[end:]
    return new


def check(conf: str) -> int:
    text = _read(conf)
    lists = LIST_RE.findall(text)
    first_end = text.find("</ruleset>")
    misplaced = [m for m in LIST_RE.finditer(text) if first_end != -1 and m.start() > first_end]
    print(f"lists declared: {len(lists)}")
    print(f"managed block: {'yes' if BEGIN in text else 'no'}")
    print(f"rulesets: {text.count('<ruleset>')}")
    if misplaced:
        print("warning: some WhoisFreaks lists are outside the first <ruleset> block")
        return 1
    return 0


def _read(path: str) -> str:
    if os.path.islink(path):
        raise SystemExit(f"{path} is a symbolic link; edit the real file instead. Nothing changed.")
    fd = os.open(path, os.O_RDONLY | NOFOLLOW)
    with os.fdopen(fd, encoding="utf-8") as fh:
        return fh.read()


def _same_owner_and_mode(fd: int, st: os.stat_result) -> None:
    os.fchmod(fd, st.st_mode & 0o777)
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
    except PermissionError:
        pass


def _backup(path: str, st: os.stat_result, data: bytes) -> str:
    stamp = time.strftime("%Y%m%d%H%M%S")
    n = 1
    while True:
        backup = f"{path}.whoisfreaks-{stamp}{'' if n == 1 else f'-{n}'}.bak"
        try:
            # O_EXCL: never write through a file or link already at this name.
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
        except FileExistsError:
            n += 1
            continue
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            _same_owner_and_mode(fh.fileno(), st)
        return backup


def _prune_backups(path: str) -> None:
    """Keep KEEP_BACKUPS backups, since they may hold other secrets: the oldest
    one, which is ossec.conf as it was before the first install, and the
    newest ones."""
    found = []
    for name in glob.glob(glob.escape(path) + ".whoisfreaks-*.bak"):
        try:
            st = os.lstat(name)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            found.append((st.st_mtime, name))
    found.sort()
    for _, name in found[1:][: max(len(found) - KEEP_BACKUPS, 0)]:
        os.remove(name)


def _write(path: str, text: str) -> None:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"{path} is not a regular file (a link?); not changed")
    fd = os.open(path, os.O_RDONLY | NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        backup = _backup(path, st, fh.read())
    fd, tmp = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.whoisfreaks.", suffix=".tmp", dir=os.path.dirname(path)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
            _same_owner_and_mode(fh.fileno(), st)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        raise
    _prune_backups(path)
    print(f"updated {path} (backup: {backup})")


def main(argv) -> int:
    if len(argv) < 3 or argv[1] not in ("add", "remove", "check"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    action, conf = argv[1], argv[2]
    if action != "add" and len(argv) > 3:
        print(f"{action} takes no options: {' '.join(argv[3:])}", file=sys.stderr)
        return 2
    if action == "check":
        return check(conf)
    if action == "add":
        if len(argv) < 4:
            print("add needs the snippet path", file=sys.stderr)
            return 2
        rest = argv[4:]
        wodle = True
        wazuh_path = DEFAULT_WAZUH_PATH
        while rest:
            word = rest.pop(0)
            if word == "--no-wodle":
                wodle = False
            elif word == "--wazuh-path" and rest and os.path.isabs(rest[0]):
                wazuh_path = rest.pop(0)
            elif word == "--wazuh-path":
                print("--wazuh-path needs an absolute path", file=sys.stderr)
                return 2
            else:
                print(f"unknown option: {word}", file=sys.stderr)
                return 2
        new = add(conf, argv[3], wodle=wodle, wazuh_path=wazuh_path)
    else:
        new = remove(conf)
    if new == _read(conf):
        print(f"{conf}: no change needed")
        return 0
    _write(conf, new)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
