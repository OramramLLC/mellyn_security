"""
Stdlib filesystem, nofollow/symlink-safety, OS file-locking, line-codec, and rotation primitives
for the unified `mellyn.core.audit` v2 ledger.

Leaf module: imports ONLY the Python standard library, `mellyn.core.normalize`, and `mellyn.core.strict_input`.
Zero Pydantic imports.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from mellyn.core.normalize import JsonObject, canonical_json_bytes
from mellyn.core.strict_input import strict_json_loads

GENESIS_PREV_HASH = "0" * 64
LEDGER_SCHEMA_VERSION: Literal[2] = 2
LEDGER_SOURCES: frozenset[str] = frozenset({"airlock", "gateway", "authorizer"})
EMPTY_JSON_OBJECT_SHA256 = hashlib.sha256(b"{}").hexdigest()
SEGMENT_SUFFIX_PREFIX = ".seg-"
ROTATION_MARKER_SUFFIX = ".rotating"
_SEGMENT_INDEX_RE = re.compile(r"^\d{6,}$")
# A copy derived from a segment (`.seg-000001.bak`, `.seg-000001.gz`, `.seg-000001~`): never read, never a segment.
_DERIVED_SEGMENT_NAME_RE = re.compile(r"^\d+\D")
_WRITER_LEASE_GUARD = threading.Lock()
_HELD_WRITER_LEASE_IDS: set[tuple[int, int]] = set()

type LedgerAnchor = tuple[int, str]
"""`(seq, entry_hash)` of an entry recorded OUTSIDE the ledger file (e.g. shipped to a log server)."""

# Characters Python's str.splitlines() treats as line breaks but json.dumps(ensure_ascii=False) leaves raw.
# Escaping them on write ensures records never split across lines while preserving exact parsed string values.
_LINE_BREAK_ESCAPES = str.maketrans({"\u0085": "\\u0085", "\u2028": "\\u2028", "\u2029": "\\u2029"})
_WIN_LOCK_TIMEOUT_SECONDS = 15.0


class LedgerIntegrityError(ValueError):
    """Raised fail-closed when an audit ledger fails symlink safety, verification, or schema checks."""


class LedgerWriterLockError(LedgerIntegrityError):
    """Raised fail-closed when another active exclusive writer already holds the audit ledger."""


class LedgerRotationBusyError(LedgerIntegrityError):
    """
    The active ledger could not be moved to its segment because the OS refused (on Windows: another handle, such as
    a reader, log shipper, or antivirus scan, has it open). Nothing was moved; the rotation can be retried later.
    """


@dataclass(frozen=True)
class CoreLedgerEntry:
    """Stdlib representation of one hash-chained `schema_version = 2` audit entry."""

    schema_version: int
    seq: int
    prev_hash: str
    entry_hash: str
    source: str
    event: JsonObject
    sig: JsonObject | None = None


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


@contextmanager
def ledger_snapshot_lock(path: Path) -> Iterator[bool]:
    """
    Briefly hold ledger `path`'s append lock (`<name>.lock`) so a reader can list segments and read the active file
    while no writer is mid-append or mid-rotation. Yields True when the lock is held.

    Read-only: the lock file is opened `O_RDONLY` and never created (no lock file means no writer to race). Yields
    False, without raising, when it is missing, a symlink, unreadable (another user's ledger), or not acquired within
    the lock timeout; the caller then falls back to verifying optimistically.
    """
    lock_path = path.with_name(path.name + ".lock")
    with ExitStack() as stack:
        locked = False
        if not (is_link_or_junction(lock_path) or is_link_or_junction(lock_path.parent)):
            try:
                fd = os.open(lock_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
            except OSError:
                fd = -1
            if fd >= 0:
                stack.callback(os.close, fd)
                try:
                    stack.enter_context(_locked_fd(fd))
                    locked = True
                except OSError:
                    locked = False
        yield locked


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


def _unlock_lease_fd(fd: int) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


class _WriterLease:
    """Process- and OS-wide exclusive writer lease on `<ledger>.writer.lock`, failing closed without blocking."""

    def __init__(self, lock_path: Path, fd: int, identity: tuple[int, int]) -> None:
        self.lock_path = lock_path
        self._fd: int | None = fd
        self._identity = identity
        self._guard = threading.Lock()

    @classmethod
    def acquire(cls, ledger_path: Path) -> _WriterLease:
        lock_path = ledger_path.with_name(ledger_path.name + ".writer.lock")
        _reject_symlink_path(lock_path)
        fd = _open_private_fd(lock_path, os.O_RDWR | os.O_CREAT)
        registered = False
        locked = False
        st = os.fstat(fd)
        identity = (st.st_dev, st.st_ino)
        try:
            with _WRITER_LEASE_GUARD:
                if identity in _HELD_WRITER_LEASE_IDS:
                    raise LedgerWriterLockError(
                        f"Audit ledger '{ledger_path}' is already held by another active exclusive writer "
                        "(one writer per audit.jsonl is required)."
                    )
                _HELD_WRITER_LEASE_IDS.add(identity)
                registered = True

            try:
                if sys.platform == "win32":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError as exc:
                raise LedgerWriterLockError(
                    f"Audit ledger '{ledger_path}' is already held by another active exclusive writer "
                    "(one writer process per audit.jsonl is required)."
                ) from exc

            return cls(lock_path, fd, identity)
        except Exception:
            if locked:
                _unlock_lease_fd(fd)
            if registered:
                with _WRITER_LEASE_GUARD:
                    _HELD_WRITER_LEASE_IDS.discard(identity)
            os.close(fd)
            raise

    def ensure_held(self) -> None:
        """
        Fail closed when `.writer.lock` no longer names the file this lease locked.

        On POSIX the lock lives on the inode: once the file is deleted or replaced (an operator clearing a "stale"
        lock, a temp-file cleaner), a second process creates a fresh file and acquires its own lease while this one
        still holds the orphaned inode. Checking before every append makes the displaced writer stop instead of
        writing alongside its successor.
        """
        with self._guard:
            if self._fd is None:
                raise LedgerWriterLockError(f"Audit ledger writer lease '{self.lock_path}' was released.")
            if _file_identity(self.lock_path) != self._identity:
                raise LedgerWriterLockError(
                    f"Audit ledger writer lease '{self.lock_path}' was deleted or replaced while held; another "
                    "writer may now own the ledger. Refusing to append (reopen the ledger to re-acquire the lease)."
                )

    def release(self) -> None:
        with self._guard:
            fd = self._fd
            if fd is None:
                return
            self._fd = None
            try:
                _unlock_lease_fd(fd)
                try:
                    os.close(fd)
                except OSError:
                    pass
            finally:
                with _WRITER_LEASE_GUARD:
                    _HELD_WRITER_LEASE_IDS.discard(self._identity)


def segment_path_for(path: Path, segment_index: int) -> Path:
    """Return the archived segment path `<name>.seg-NNNNNN` for a 1-based `segment_index`."""
    if isinstance(segment_index, bool) or segment_index < 1:
        raise ValueError(f"segment_index must be a positive integer, got {segment_index!r}.")
    return path.with_name(f"{path.name}{SEGMENT_SUFFIX_PREFIX}{segment_index:06d}")


@dataclass(frozen=True)
class RotationMarker:
    """
    Durable record that a segment rotation has begun, written (and fsynced) BEFORE the active file is moved.

    It is the only evidence that an active ledger that is missing or empty while archived segments exist is the
    remains of a crash mid-rotation, rather than a truncated or deleted ledger; the writer will not resume such a
    ledger without it. It pins the segment about to be archived so a marker cannot vouch for different bytes.
    """

    segment_name: str
    segment_index: int
    segment_sha256: str
    last_seq: int
    last_hash: str


_MAX_ROTATION_MARKER_BYTES = 4096


def rotation_marker_path_for(path: Path) -> Path:
    """Return `<name>.rotating`, the marker present only while a segment rotation is in progress (or crashed)."""
    return path.with_name(path.name + ROTATION_MARKER_SUFFIX)


def write_rotation_marker(path: Path, marker: RotationMarker) -> None:
    """Durably write the rotation marker for ledger `path` (symlinks refused, `0o600`, fsync file and folder)."""
    marker_path = rotation_marker_path_for(path)
    _reject_symlink_path(marker_path)
    payload = canonical_json_bytes(
        {
            "segment_name": marker.segment_name,
            "segment_index": marker.segment_index,
            "segment_sha256": marker.segment_sha256,
            "last_seq": marker.last_seq,
            "last_hash": marker.last_hash,
        }
    )
    fd = _open_private_fd(marker_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    try:
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_parent_dir(marker_path)


def read_rotation_marker(path: Path) -> RotationMarker | None:
    """Return the rotation marker for ledger `path`, or None when it is absent, unreadable, or malformed."""
    marker_path = rotation_marker_path_for(path)
    try:
        raw = read_regular_file_nofollow(marker_path)
    except OSError:
        return None
    if len(raw) > _MAX_ROTATION_MARKER_BYTES:
        return None
    try:
        obj = strict_json_loads(raw)
    except ValueError:  # malformed JSON, strict-parser rejections, and non-UTF-8 bytes
        return None
    if not isinstance(obj, dict):
        return None
    name, index, sha, last_seq, last_hash = (
        obj.get("segment_name"),
        obj.get("segment_index"),
        obj.get("segment_sha256"),
        obj.get("last_seq"),
        obj.get("last_hash"),
    )
    if not (
        isinstance(name, str)
        and isinstance(index, int)
        and not isinstance(index, bool)
        and isinstance(sha, str)
        and isinstance(last_seq, int)
        and not isinstance(last_seq, bool)
        and isinstance(last_hash, str)
    ):
        return None
    return RotationMarker(
        segment_name=name, segment_index=index, segment_sha256=sha, last_seq=last_seq, last_hash=last_hash
    )


def remove_rotation_marker(path: Path) -> None:
    """Delete the rotation marker for ledger `path` (if any) and make the deletion durable."""
    marker_path = rotation_marker_path_for(path)
    try:
        marker_path.unlink()
    except FileNotFoundError:
        return
    _fsync_parent_dir(marker_path)


def ledger_state_fingerprint(path: Path) -> tuple[tuple[str, int, int], ...]:
    """
    Cheap snapshot (name, size, mtime) of the active ledger, its segments, and its rotation marker.

    A verifier compares the snapshot taken before and after reading: if they differ, a writer appended or rotated
    while it read, and a failed verification may be an artefact of reading a moving target rather than tampering.
    """
    names = {path.name, rotation_marker_path_for(path).name}
    prefix = f"{path.name}{SEGMENT_SUFFIX_PREFIX}"
    found: list[tuple[str, int, int]] = []
    try:
        with os.scandir(path.parent) as entries:
            for entry in entries:
                if entry.name not in names and not entry.name.startswith(prefix):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                found.append((entry.name, st.st_size, st.st_mtime_ns))
    except OSError:
        return ()
    return tuple(sorted(found))


def discover_ledger_segments(path: Path) -> list[Path]:
    """
    Discover contiguous archived segments (`<name>.seg-000001`, ...) in sequence order.

    Fails closed on symlinks/junctions, non-regular files, malformed suffixes, or numbering gaps. Files derived from a
    segment by another tool (`<name>.seg-000001.bak`, `.gz`, an editor's `~` backup) are ignored rather than refused:
    they are never read, and hiding a segment under such a name is no different from deleting it, which the chain
    already detects (gap, or a continuation header naming a missing predecessor).
    """
    _reject_symlink_path(path)
    parent = path.parent
    if not parent.exists():
        return []
    if not parent.is_dir():
        raise LedgerIntegrityError(f"Audit ledger parent '{parent}' is not a directory.")

    prefix = f"{path.name}{SEGMENT_SUFFIX_PREFIX}"
    by_index: dict[int, Path] = {}
    for entry in parent.iterdir():
        if not entry.name.startswith(prefix):
            continue
        if _DERIVED_SEGMENT_NAME_RE.match(entry.name[len(prefix) :]) is not None:
            continue
        if is_link_or_junction(entry):
            raise LedgerIntegrityError(f"Refusing symlink or junction audit ledger segment '{entry}'.")
        if not entry.is_file():
            raise LedgerIntegrityError(f"Refusing non-regular audit ledger segment '{entry}'.")
        raw_idx = entry.name[len(prefix) :]
        if _SEGMENT_INDEX_RE.fullmatch(raw_idx) is None:
            raise LedgerIntegrityError(f"Malformed audit ledger segment filename '{entry.name}'.")
        idx = int(raw_idx)
        expected_suffix = f"{idx:06d}" if idx < 1_000_000 else str(idx)
        if idx < 1 or raw_idx != expected_suffix:
            raise LedgerIntegrityError(f"Malformed audit ledger segment index in '{entry.name}'.")
        if idx in by_index:
            raise LedgerIntegrityError(f"Duplicate audit ledger segment index {idx} for '{path}'.")
        by_index[idx] = entry

    if not by_index:
        return []

    ordered_indices = sorted(by_index)
    for expected_idx, found_idx in enumerate(ordered_indices, start=1):
        if found_idx != expected_idx:
            raise LedgerIntegrityError(
                f"Missing rotated ledger segment '{segment_path_for(path, expected_idx).name}' "
                f"before '{by_index[found_idx].name}'."
            )
    return [by_index[idx] for idx in ordered_indices]


def _fsync_parent_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _move_to_segment(path: Path, *, segment_index: int) -> Path:
    """Move an active ledger file to its 1-based archived segment without overwriting existing files."""
    _reject_symlink_path(path)
    target = segment_path_for(path, segment_index)
    _reject_symlink_path(target)
    if target.exists() or is_link_or_junction(target):
        raise LedgerIntegrityError(f"Target audit ledger segment already exists: '{target}'.")

    if os.name == "posix" and hasattr(os, "link"):
        try:
            os.link(path, target)
        except FileExistsError as exc:
            raise LedgerIntegrityError(f"Target audit ledger segment already exists: '{target}'.") from exc
        except OSError:
            pass
        else:
            try:
                path.unlink()
            except OSError as exc:
                target.unlink(missing_ok=True)
                raise LedgerIntegrityError(
                    f"Could not unlink active ledger '{path}' after linking '{target}': {exc}"
                ) from exc
            _fsync_parent_dir(target)
            return target

    if target.exists() or is_link_or_junction(target):
        raise LedgerIntegrityError(f"Target audit ledger segment already exists: '{target}'.")
    try:
        path.rename(target)
    except FileExistsError as exc:
        raise LedgerIntegrityError(f"Target audit ledger segment already exists: '{target}'.") from exc
    except PermissionError as exc:
        if sys.platform == "win32":
            raise LedgerRotationBusyError(
                f"Could not move audit ledger '{path}' to segment '{target}' (in use; rotation deferred): {exc}"
            ) from exc
        raise LedgerIntegrityError(f"Could not move audit ledger '{path}' to segment '{target}': {exc}") from exc
    except OSError as exc:
        raise LedgerIntegrityError(f"Could not move audit ledger '{path}' to segment '{target}': {exc}") from exc
    _fsync_parent_dir(target)
    return target


def write_atomic_text(
    path: Path,
    text: str,
    *,
    mode: int = 0o644,
    link_checker: Callable[[Path], bool] | None = None,
) -> Path:
    """Write UTF-8 `text` atomically via an exclusive non-symlink sibling temporary file."""
    checker = is_link_or_junction if link_checker is None else link_checker
    if checker(path) or checker(path.parent):
        raise OSError(f"Refusing symlink or junction target '{path}'.")
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if checker(path):
            raise OSError(f"Refusing symlink or junction target '{path}'.")
        os.replace(tmp, path)
    except OSError:
        if fd >= 0:
            os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    return path
