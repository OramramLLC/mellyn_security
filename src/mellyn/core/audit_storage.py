"""
Stdlib filesystem, nofollow/symlink-safety, OS file-locking, line-codec, and rotation primitives
for the unified `mellyn.core.audit` v2 ledger.

Leaf module: imports ONLY the Python standard library and `mellyn.core.normalize`. Zero Pydantic imports.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from mellyn.core.normalize import JsonObject, canonical_json_bytes

GENESIS_PREV_HASH = "0" * 64
LEDGER_SCHEMA_VERSION: Literal[2] = 2
LEDGER_SOURCES: frozenset[str] = frozenset({"airlock", "gateway", "authorizer"})
EMPTY_JSON_OBJECT_SHA256 = hashlib.sha256(b"{}").hexdigest()

type LedgerAnchor = tuple[int, str]
"""`(seq, entry_hash)` of an entry recorded OUTSIDE the ledger file (e.g. shipped to a log server)."""

# Characters Python's str.splitlines() treats as line breaks but json.dumps(ensure_ascii=False) leaves raw.
# Escaping them on write ensures records never split across lines while preserving exact parsed string values.
_LINE_BREAK_ESCAPES = str.maketrans({"\u0085": "\\u0085", "\u2028": "\\u2028", "\u2029": "\\u2029"})
_WIN_LOCK_TIMEOUT_SECONDS = 15.0


class LedgerIntegrityError(ValueError):
    """Raised fail-closed when an audit ledger fails symlink safety, verification, or schema checks."""


@dataclass(frozen=True)
class CoreLedgerEntry:
    """Stdlib representation of one hash-chained `schema_version = 2` audit entry."""

    schema_version: int
    seq: int
    prev_hash: str
    entry_hash: str
    source: str
    event: JsonObject


def split_audit_lines(text: str) -> list[str]:
    """Split a ledger into records on `"\\n"` only (escaping U+0085/U+2028/U+2029 prevents spurious breaks)."""
    return text.split("\n")


def encode_ledger_line(entry_obj: JsonObject) -> bytes:
    """Serialize a canonical JSON ledger line with U+0085/U+2028/U+2029 escaped for single-line integrity."""
    canonical_text = canonical_json_bytes(entry_obj).decode("utf-8")
    return canonical_text.translate(_LINE_BREAK_ESCAPES).encode("utf-8")


def is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def _reject_symlink_path(path: Path) -> None:
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise LedgerIntegrityError(f"Refusing symlink or junction audit ledger path '{path}'.")


def read_regular_file_nofollow(path: Path) -> bytes:
    """Read `path` using `O_NOFOLLOW` + `fstat(S_ISREG)`, refusing symlinks, junctions, and special files."""
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise OSError(f"Refusing symlink or junction path '{path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular file '{path}'.")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _open_private_fd(path: Path, flags: int) -> int:
    open_flags = flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, open_flags, 0o600)
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    return fd


@contextmanager
def _locked_fd(fd: int) -> Iterator[None]:
    """Hold an exclusive OS lock on the open lock file `fd` so concurrent processes cannot fork the chain."""
    if sys.platform == "win32":
        import msvcrt

        deadline = time.monotonic() + _WIN_LOCK_TIMEOUT_SECONDS
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.005)
        try:
            yield
        finally:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    """Open `lock_path` (refusing symlinks) and hold an exclusive OS lock on it."""
    _reject_symlink_path(lock_path)
    fd = _open_private_fd(lock_path, os.O_RDWR | os.O_CREAT)
    try:
        with _locked_fd(fd):
            yield
    finally:
        os.close(fd)


def _file_identity(path: Path) -> tuple[int, int] | None:
    """`(st_dev, st_ino)` of the file at `path` itself (symlinks not followed), or None when it is missing."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino)


class _HeldFile:
    """
    A file descriptor kept open across appends, reopened whenever the path no longer names the same file.

    Opening the ledger and its lock file on every append cost about 4 ms per open on Windows (antivirus scans each
    open of a file being written). Holding them open keeps every check: before each use the path is re-checked
    for symlinks and compared, by device and inode, with the open descriptor, so a file swapped or replaced under
    the same name is reopened (and a symlink refused) rather than written through a stale handle.
    """

    def __init__(self, path: Path, flags: int) -> None:
        self.path = path
        self._flags = flags
        self.fd: int | None = None

    def get(self) -> int:
        _reject_symlink_path(self.path)
        if self.fd is not None:
            current = _file_identity(self.path)
            held = os.fstat(self.fd)
            if current == (held.st_dev, held.st_ino):
                return self.fd
            self.close()
        self.fd = _open_private_fd(self.path, self._flags)
        return self.fd

    def close(self) -> None:
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


def _rotate_aside(path: Path, *, tag: str, now_fn: Callable[[], datetime]) -> Path:
    """Move a legacy ledger to `<name>.<tag>-<UTC>[-N]` in the same folder without overwriting anything."""
    stamp = now_fn().astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    for attempt in range(64):
        target = (
            path.with_name(f"{path.name}.{tag}-{stamp}")
            if attempt == 0
            else path.with_name(f"{path.name}.{tag}-{stamp}-{attempt}")
        )
        if target.exists() or is_link_or_junction(target):
            continue
        if os.name == "posix" and hasattr(os, "link"):
            try:
                os.link(path, target)
            except FileExistsError:
                continue
            except OSError:
                pass
            else:
                try:
                    path.unlink()
                except OSError as exc:
                    target.unlink(missing_ok=True)
                    raise LedgerIntegrityError(f"Could not move legacy audit ledger '{path}' aside: {exc}") from exc
                return target
        try:
            path.rename(target)
            return target
        except FileExistsError:
            continue
        except OSError as exc:
            raise LedgerIntegrityError(f"Could not move legacy audit ledger '{path}' aside: {exc}") from exc
    raise LedgerIntegrityError(f"Could not move legacy audit ledger '{path}' aside: target names exhausted.")
