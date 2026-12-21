"""Feed day files, external sort, CDB list writing and list search.

Layout under <state_dir>/feeds/<feed>/:

* <day>.part          rows of the day being downloaded ("domain<TAB>value")
* <day>.archive.gz    optional full rows as JSON Lines, one gzip member per page
* <day>.tsv           finished day: sorted, one line per domain

Both .part and .archive.gz are only ever appended to. A checkpoint stores
their sizes after each page, so a resumed run truncates them back to the
last checkpoint and repeats only the page that was interrupted. Nothing is
counted twice and nothing is lost.

Sorting uses fixed-size chunks and a k-way merge, so memory stays bounded
even for feeds with millions of rows a day.

CDB lists are written as "key:value" lines sorted by key. Wazuh does not need
the order, but it lets the integration look a domain up with a binary search
on disk instead of loading the list into memory.
"""

from __future__ import annotations

import gzip
import hashlib
import heapq
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import date
from typing import Container, Dict, IO, Iterable, Iterator, List, Optional, Tuple

from .errors import LocalWriteError

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)
CONFIDENCE_RE = re.compile(r"^\d+(\.\d+)?$")


# Sharp s, final sigma, zero width joiner and non-joiner.
IDNA_DEVIATIONS = ("\u00df", "\u03c2", "\u200d", "\u200c")


def normalize_domain(value: str) -> Optional[str]:
    """Lower-case, strip a trailing dot and IDNA-encode. None if invalid."""
    if not value:
        return None
    name = value.strip().strip('"').lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or len(name) > 253:
        return None
    if not name.isascii():
        if any(ch in name for ch in IDNA_DEVIATIONS):
            # IDNA 2003 maps these to other letters (sharp s becomes "ss"),
            # which would match a different, real domain in the lists.
            return None
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not HOSTNAME_RE.match(name):
        return None
    return name


def normalize_confidence(value: str) -> str:
    value = (value or "").strip()
    return value if CONFIDENCE_RE.match(value) else ""


def fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def truncate_to(path: str, size: int) -> None:
    """Truncate (or create) a file to exactly size bytes."""
    with open(path, "ab") as fh:
        fh.truncate(size)


def file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


class DayFiles:
    """Paths and helpers for one feed day."""

    def __init__(self, feed_dir: str, day: date) -> None:
        self.dir = feed_dir
        self.day = day
        stem = os.path.join(feed_dir, day.isoformat())
        self.part = stem + ".part"
        self.archive = stem + ".archive.gz"
        self.final = stem + ".tsv"
        self.final_archive = stem + ".jsonl.gz"

    def prepare(self, part_size: int, archive_size: int, archive: bool) -> None:
        os.makedirs(self.dir, exist_ok=True)
        truncate_to(self.part, part_size)
        if archive:
            truncate_to(self.archive, archive_size)
        else:
            # Left by an earlier attempt with archive on. Removed now so it can
            # never be kept as this day's archive when the day is finished.
            remove_quietly(self.archive)

    def rewind(self, part_size: int, archive_size: int, archive: bool) -> None:
        """Cut the day files back to a checkpoint (drops a page not kept)."""
        truncate_to(self.part, part_size)
        if archive:
            truncate_to(self.archive, archive_size)

    def discard(self) -> None:
        for p in (self.part, self.archive):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass


class PageWriter:
    """Appends one page of rows to the day files, then closes them.

    A failed write raises LocalWriteError, so a full or read-only disk is
    reported as a file problem and never retried as a network error.
    """

    def __init__(self, files: DayFiles, archive: bool) -> None:
        self._files = files
        self._raw: Optional[IO[bytes]] = None
        self._archive: Optional[gzip.GzipFile] = None
        try:
            self._part = open(files.part, "a", encoding="utf-8", newline="\n")
            if archive:
                # A new gzip member per page keeps the file valid after truncation.
                self._raw = open(files.archive, "ab")
                self._archive = gzip.GzipFile(fileobj=self._raw, mode="ab", compresslevel=5)
        except OSError as exc:
            self.abort()
            raise LocalWriteError(files.dir, exc) from None
        self.valid = 0
        self.invalid = 0

    def write(self, domain: Optional[str], value: str, record: Optional[Dict[str, str]]) -> None:
        try:
            if domain:
                self._part.write(f"{domain}\t{value}\n")
                self.valid += 1
            else:
                self.invalid += 1
        except OSError as exc:
            raise LocalWriteError(self._files.part, exc) from None
        if self._archive is not None and record is not None:
            clean = {k: v for k, v in record.items() if v not in ("", None)}
            try:
                self._archive.write((json.dumps(clean, ensure_ascii=False) + "\n").encode("utf-8"))
            except OSError as exc:
                raise LocalWriteError(self._files.archive, exc) from None

    def close(self) -> None:
        """Flush both files to disk, so the checkpoint saved next is true."""
        try:
            self._part.flush()
            os.fsync(self._part.fileno())
            self._part.close()
        except OSError as exc:
            raise LocalWriteError(self._files.part, exc) from None
        if self._archive is not None and self._raw is not None:
            try:
                self._archive.close()
                self._raw.flush()
                os.fsync(self._raw.fileno())
                self._raw.close()
            except OSError as exc:
                raise LocalWriteError(self._files.archive, exc) from None

    def abort(self) -> None:
        for fh in (getattr(self, "_part", None), self._archive, self._raw):
            if fh is None:
                continue
            try:
                fh.close()
            except OSError:
                pass


# sorting and merging ---------------------------------------------------------


def _key(line: str) -> str:
    return line.split("\t", 1)[0]


def unique_keep_last(lines: Iterable[str]) -> Iterator[str]:
    """Collapse runs of the same key in sorted input, keeping the last line.

    Input is sorted by (key, value), so the last line of a run carries the
    highest value: the highest confidence for threat feeds and the newest
    day for NRD feeds.
    """
    pending: Optional[str] = None
    pending_key: Optional[str] = None
    for line in lines:
        key = _key(line)
        if pending is not None and key != pending_key:
            yield pending
        pending, pending_key = line, key
    if pending is not None:
        yield pending


def external_sort_unique(src: str, dst: str, chunk_lines: int, tmp_dir: str) -> int:
    """Sort src ("key<TAB>value" lines) into dst, one line per key."""
    runs: List[str] = []
    os.makedirs(tmp_dir, exist_ok=True)
    try:
        with open(src, encoding="utf-8", newline="\n") as fh:
            while True:
                chunk = []
                for line in fh:
                    chunk.append(line if line.endswith("\n") else line + "\n")
                    if len(chunk) >= chunk_lines:
                        break
                if not chunk:
                    break
                chunk.sort()
                fd, run = tempfile.mkstemp(prefix="run-", suffix=".tmp", dir=tmp_dir)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
                    out.writelines(unique_keep_last(chunk))
                runs.append(run)
                if len(chunk) < chunk_lines:
                    break
        handles = open_all(runs)
        count = 0
        try:
            fd, tmp_dst = private_temp(dst)
        except BaseException:
            for h in handles:
                h.close()
            raise
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
                for line in unique_keep_last(heapq.merge(*handles)):
                    out.write(line)
                    count += 1
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            remove_quietly(tmp_dst)
            raise
        finally:
            for h in handles:
                h.close()
        os.replace(tmp_dst, dst)
        return count
    finally:
        for r in runs:
            try:
                os.remove(r)
            except FileNotFoundError:
                pass


@dataclass
class ListWriteResult:
    path: str
    entries: int
    changed: bool
    sha256: str
    excluded: int = 0


def _sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()
    except FileNotFoundError:
        return None


def open_all(paths: List[str]) -> List[IO[str]]:
    """Open every path for reading; on a failure close the ones already open."""
    handles: List[IO[str]] = []
    try:
        for p in paths:
            handles.append(open(p, encoding="utf-8", newline="\n"))
    except BaseException:
        for h in handles:
            h.close()
        raise
    return handles


def private_temp(path: str) -> Tuple[int, str]:
    """A new, exclusive temporary file next to path: (fd, temp path).

    The name starts with a dot and ends in .tmp: Wazuh's cluster never copies
    .tmp files, and it is never "<list>.tmp", the name analysisd uses while
    it compiles a list into its .cdb.
    """
    directory = os.path.dirname(path) or "."
    return tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=directory)


# The Wazuh API refuses an empty list file ("Bad format in CDB list"), and one
# such file makes the dashboard's CDB Lists page show no list at all. A list
# without entries therefore holds this one name: .invalid names never resolve
# (RFC 6761), and enrichment ignores the suffix, so it never matches traffic.
EMPTY_LIST_KEY = "whoisfreaks-empty-list.invalid"
EMPTY_LIST_LINE = f"{EMPTY_LIST_KEY}:0\n"


def list_has_entries(path: str) -> bool:
    """True when the list file holds at least one real entry."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            first = fh.readline()
    except OSError:
        return False
    return bool(first.strip()) and first != EMPTY_LIST_LINE


def write_cdb_list(
    day_files: List[str],
    list_path: str,
    *,
    mode: int = 0o660,
    exclude: Optional[Container[str]] = None,
) -> ListWriteResult:
    """Merge sorted day files into a Wazuh CDB list, atomically.

    Names in exclude are left out (see exclude.py). The file is only replaced
    when its content changes. The new file gets a fresh modification time:
    analysisd recompiles a list only when it is newer than its .cdb.
    """
    directory = os.path.dirname(list_path)
    if not os.path.isdir(directory):
        # analysisd (user wazuh) writes the compiled .cdb next to each list.
        os.makedirs(directory, mode=0o770, exist_ok=True)
    fd, tmp = private_temp(list_path)
    digest = hashlib.sha256()
    count = 0
    excluded = 0
    try:
        handles = open_all(day_files)
    except BaseException:
        os.close(fd)
        remove_quietly(tmp)
        raise
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            for line in unique_keep_last(heapq.merge(*handles)):
                key, _, value = line.rstrip("\n").partition("\t")
                if exclude and key in exclude:
                    excluded += 1
                    continue
                entry = f"{key}:{value}\n"
                out.write(entry)
                digest.update(entry.encode("utf-8"))
                count += 1
            if count == 0:
                out.write(EMPTY_LIST_LINE)
                digest.update(EMPTY_LIST_LINE.encode("utf-8"))
            os.fchmod(out.fileno(), mode)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        remove_quietly(tmp)
        raise
    finally:
        for h in handles:
            h.close()
    new_hash = digest.hexdigest()
    if _sha256(list_path) == new_hash:
        remove_quietly(tmp)
        return ListWriteResult(list_path, count, False, new_hash, excluded)
    os.replace(tmp, list_path)
    os.utime(list_path)
    fsync_dir(directory)
    return ListWriteResult(list_path, count, True, new_hash, excluded)


# list search -----------------------------------------------------------------


def search_list(path: str, key: str) -> Optional[str]:
    """Binary search a sorted "key:value" CDB list. Returns the value or None."""
    target = key.encode("utf-8")
    try:
        fh = open(path, "rb")
    except OSError:
        return None
    with fh:
        size = fh.seek(0, os.SEEK_END)
        lo, hi = 0, size

        def line_after(pos: int) -> bytes:
            fh.seek(pos)
            if pos > 0:
                fh.readline()
            return fh.readline()

        while lo < hi:
            mid = (lo + hi) // 2
            line = line_after(mid)
            if not line:
                hi = mid
                continue
            if line.split(b":", 1)[0] < target:
                lo = mid + 1
            else:
                hi = mid
        line = line_after(lo)
        k, sep, v = line.rstrip(b"\r\n").partition(b":")
        if sep and k == target:
            return v.decode("utf-8", "replace")
    return None


# Two-label names such as co.uk or gov.cn are public suffixes, not domains a
# person registers. The threat feeds list a few of them; matching them as a
# parent of every name below would flag whole countries.
_SLD_LABELS = frozenset(
    "ac co com edu gob gouv gov govt int ltd mil ne net nic nom or org plc sch "
    "go web info biz firm gen ind res tm lg ed gr".split()
)


def looks_like_public_suffix(name: str) -> bool:
    labels = name.split(".")
    if len(labels) == 1:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SLD_LABELS


def registrable_domain(name: str) -> str:
    """The registered domain under a host name, by a simple rule.

    login.example.com gives example.com, a.example.co.uk gives example.co.uk.
    Suffixes outside the common second-level list (for example
    city.state.us) keep their last two labels; the lookup then simply
    finds nothing, which costs one credit at most.
    """
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    keep = 3 if looks_like_public_suffix(".".join(labels[-2:])) else 2
    return ".".join(labels[-keep:])


def candidate_names(domain: str, parents: bool) -> List[Tuple[str, str]]:
    """The domain itself, then its parents (never a public-suffix-like name)."""
    out = [(domain, "exact")]
    if not parents:
        return out
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if looks_like_public_suffix(parent):
            break
        out.append((parent, "parent"))
    return out


def remove_quietly(path: str) -> None:
    try:
        # A link to a folder is removed as a link; rmtree refuses links.
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    except FileNotFoundError:
        pass
