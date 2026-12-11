"""Durable fail-closed state store backends for the Mellyn Security Authorizer."""

from __future__ import annotations

import os
import sqlite3
import threading
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from mellyn.core.budgets import (
    BudgetCheckResult,
    BudgetExceededKind,
    CallBudgetConfig,
    InMemoryBudgetTracker,
    validate_operator_session_id,
)
from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.egress.guards import SQLITE_FILE_SUFFIXES, OwnedFile
from mellyn.models import (
    ApprovalGrant,
    TaintLevel,
    TaintSource,
    canonical_json_value,
    max_taint_level,
)

STATE_SCHEMA_VERSION = 3
_UTC_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_V1_SCHEMA_COLUMNS: dict[str, frozenset[str]] = {
    "schema_meta": frozenset({"key", "value"}),
    "sessions": frozenset({"session_id", "created_at_us", "last_seen_at_us", "tainted", "taint_count"}),
    "session_taints": frozenset({"id", "session_id", "source_type", "origin", "recorded_at_us", "formatted_entry"}),
    "grants": frozenset(
        {
            "grant_id",
            "session_id",
            "tool_name",
            "mcp_server",
            "mcp_method",
            "arguments_json",
            "approved_by",
            "expires_at_us",
            "max_uses",
            "uses",
        }
    ),
}

_V2_SCHEMA_COLUMNS: dict[str, frozenset[str]] = {
    "schema_meta": frozenset({"key", "value"}),
    "sessions": frozenset({"session_id", "created_at_us", "last_seen_at_us", "tainted", "taint_count", "taint_level"}),
    "session_taints": frozenset(
        {"id", "session_id", "source_type", "origin", "recorded_at_us", "formatted_entry", "provenance"}
    ),
    "grants": frozenset(
        {
            "grant_id",
            "session_id",
            "tool_name",
            "mcp_server",
            "mcp_method",
            "arguments_json",
            "approved_by",
            "expires_at_us",
            "max_uses",
            "uses",
            "scope_path_globs_json",
            "max_taint_level",
        }
    ),
}

_REQUIRED_SCHEMA_COLUMNS: dict[str, frozenset[str]] = {
    **_V2_SCHEMA_COLUMNS,
    "session_call_budgets": frozenset({"session_id", "total_calls"}),
    "session_tool_budgets": frozenset({"session_id", "tool_key", "call_count"}),
    "session_burst_calls": frozenset({"id", "session_id", "called_at_us"}),
}

_SQL_CREATE_SCHEMA_META = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

_SQL_CREATE_SESSIONS = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    created_at_us INTEGER NOT NULL,
    last_seen_at_us INTEGER NOT NULL,
    tainted INTEGER NOT NULL CHECK (tainted IN (0, 1)),
    taint_count INTEGER NOT NULL CHECK (taint_count >= 0),
    taint_level TEXT NOT NULL DEFAULT 'clean' CHECK (taint_level IN ('clean', 'workspace', 'external'))
)
"""

_SQL_CREATE_SESSION_TAINTS = """
CREATE TABLE IF NOT EXISTS session_taints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    source_type TEXT NOT NULL,
    origin TEXT NOT NULL,
    recorded_at_us INTEGER NOT NULL,
    formatted_entry TEXT NOT NULL,
    provenance TEXT NOT NULL DEFAULT 'external' CHECK (provenance IN ('workspace', 'external'))
)
"""

_SQL_CREATE_SESSION_TAINTS_IDX = """
CREATE INDEX IF NOT EXISTS idx_session_taints_session_id
ON session_taints (session_id, id)
"""

_SQL_CREATE_GRANTS = """
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    mcp_server TEXT,
    mcp_method TEXT,
    arguments_json TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    expires_at_us INTEGER NOT NULL,
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
    uses INTEGER NOT NULL CHECK (uses >= 0 AND uses <= max_uses),
    scope_path_globs_json TEXT,
    max_taint_level TEXT CHECK (max_taint_level IS NULL OR max_taint_level IN ('clean', 'workspace', 'external'))
)
"""

_SQL_CREATE_GRANTS_IDX = """
CREATE INDEX IF NOT EXISTS idx_grants_session_id
ON grants (session_id)
"""

_SQL_CREATE_SESSION_CALL_BUDGETS = """
CREATE TABLE IF NOT EXISTS session_call_budgets (
    session_id TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    total_calls INTEGER NOT NULL CHECK (total_calls >= 0)
)
"""

_SQL_CREATE_SESSION_TOOL_BUDGETS = """
CREATE TABLE IF NOT EXISTS session_tool_budgets (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    tool_key TEXT NOT NULL,
    call_count INTEGER NOT NULL CHECK (call_count >= 0),
    PRIMARY KEY (session_id, tool_key)
)
"""

_SQL_CREATE_SESSION_BURST_CALLS = """
CREATE TABLE IF NOT EXISTS session_burst_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    called_at_us INTEGER NOT NULL
)
"""

_SQL_CREATE_SESSION_BURST_CALLS_IDX = """
CREATE INDEX IF NOT EXISTS idx_session_burst_calls_session_time
ON session_burst_calls (session_id, called_at_us)
"""

_V3_BUDGET_DDL: tuple[str, ...] = (
    _SQL_CREATE_SESSION_CALL_BUDGETS,
    _SQL_CREATE_SESSION_TOOL_BUDGETS,
    _SQL_CREATE_SESSION_BURST_CALLS,
    _SQL_CREATE_SESSION_BURST_CALLS_IDX,
)

_SCHEMA_DDL: tuple[str, ...] = (
    _SQL_CREATE_SCHEMA_META,
    _SQL_CREATE_SESSIONS,
    _SQL_CREATE_SESSION_TAINTS,
    _SQL_CREATE_SESSION_TAINTS_IDX,
    _SQL_CREATE_GRANTS,
    _SQL_CREATE_GRANTS_IDX,
    *_V3_BUDGET_DDL,
)


# Indexes this module creates, by name. SQLite's own `sqlite_autoindex_*` (for TEXT primary keys) and the
# `sqlite_sequence` table (for AUTOINCREMENT) are also expected; nothing else is.
_EXPECTED_INDEXES: frozenset[str] = frozenset(
    {
        "idx_session_taints_session_id",
        "idx_grants_session_id",
        "idx_session_burst_calls_session_time",
    }
)


def _is_expected_object(kind: str, name: str, table: str) -> bool:
    if kind == "table":
        return name in _REQUIRED_SCHEMA_COLUMNS or name == "sqlite_sequence"
    if kind == "index":
        if table not in _REQUIRED_SCHEMA_COLUMNS:
            return False
        return name in _EXPECTED_INDEXES or name.startswith("sqlite_autoindex_")
    return False  # triggers and views are never part of the schema


class StateStoreError(RuntimeError):
    """Raised when persistent authorizer state is corrupt, incompatible, unwritable, or closed (fail closed)."""


class SessionLimitError(RuntimeError):
    """The authorizer already holds max_sessions active sessions. Existing sessions are not evicted."""


class _BudgetExceededRollback(Exception):
    """Internal rollback sentinel raised inside `_write_tx` when an atomic SQLite budget check fails."""

    def __init__(self, result: BudgetCheckResult) -> None:
        super().__init__(result.reason)
        self.result = result


@dataclass(frozen=True)
class SessionSnapshot:
    """Immutable snapshot of a session and its bounded taint history."""

    session_id: str
    created_at: datetime
    last_seen_at: datetime
    tainted: bool
    taint_count: int
    taint_sample: tuple[TaintSource, ...]
    taint_entries: tuple[str, ...]
    taint_level: TaintLevel = TaintLevel.CLEAN


def _dt_to_us(value: datetime) -> int:
    if value.tzinfo is None or value.utcoffset() is None:
        raise StateStoreError("Naive datetime without timezone is not permitted in authorizer state.")
    delta = value.astimezone(UTC) - _UTC_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _us_to_dt(micros: int) -> datetime:
    return _UTC_EPOCH + timedelta(microseconds=micros)


class AuthorizerStateStore(Protocol):
    """Storage abstraction for sessions, taint history, and single-use human grants."""

    def create_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> None: ...

    def ensure_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> bool:
        """Create `session_id` if absent (returning True) or touch and resume it if present (returning False)."""
        ...

    def has_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> bool: ...

    def touch_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> SessionSnapshot | None: ...

    def record_taint(
        self,
        session_id: str,
        source: TaintSource,
        formatted_entry: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_taint_sample: int,
        missing_ok: bool = False,
    ) -> tuple[int, tuple[str, ...]] | None: ...

    def get_session_snapshot(self, session_id: str) -> SessionSnapshot | None: ...

    def issue_grant(
        self,
        grant: ApprovalGrant,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None: ...

    def issue_grants(
        self,
        grants: Sequence[ApprovalGrant],
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None:
        """Store every grant or none: raise `KeyError` without storing any if one names an unknown session."""
        ...

    def list_usable_grants(self, session_id: str, *, now: datetime) -> list[ApprovalGrant]: ...

    def consume_grant(self, grant_id: str, *, now: datetime) -> bool: ...

    def restore_grant(self, grant: ApprovalGrant, *, now: datetime) -> bool:
        """
        Give back one use that `consume_grant` took from `grant`, re-creating a spent grant if it was deleted.

        Only for undoing this caller's own consumption when the decision it paid for could not be audited, so a
        spent use always matches an audited ALLOW. Returns False, restoring nothing, once the grant has expired or
        its session is gone.
        """
        ...

    def active_grants_snapshot(self) -> dict[str, ApprovalGrant]: ...

    def reserve_call_budget(
        self,
        session_id: str,
        *,
        budget: CallBudgetConfig,
        tool_key: str,
        fallback_tool_name: str | None = None,
        now: datetime,
        observe_only: bool = False,
    ) -> BudgetCheckResult: ...

    def close(self) -> None: ...


@dataclass
class _InMemorySessionRecord:
    created_at: datetime
    last_seen_at: datetime
    tainted: bool = False
    taint_count: int = 0
    taint_sample: deque[TaintSource] = field(default_factory=deque)
    taint_entries: deque[str] = field(default_factory=deque)
    taint_level: TaintLevel = TaintLevel.CLEAN


class InMemoryStateStore:
    """Thread-safe ephemeral state store keeping sessions, taint, and grants in process memory."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, _InMemorySessionRecord] = {}
        self._grants: dict[str, ApprovalGrant] = {}
        self._grant_uses: dict[str, int] = {}
        self._budgets = InMemoryBudgetTracker()

    def _evict_session_locked(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)
        self._budgets.evict_session(session_id)
        stale_grants = [gid for gid, grant in self._grants.items() if grant.session_id == session_id]
        for gid in stale_grants:
            del self._grants[gid]
            self._grant_uses.pop(gid, None)

    def _prune_sessions_locked(self, now: datetime, session_ttl_seconds: int | None) -> None:
        if session_ttl_seconds is None:
            return
        cutoff = now - timedelta(seconds=session_ttl_seconds)
        expired = [sid for sid, state in self._sessions.items() if state.last_seen_at < cutoff]
        for sid in expired:
            self._evict_session_locked(sid)

    def _prune_grants_locked(self, now: datetime) -> None:
        for grant_id in [g.grant_id for g in self._grants.values() if not g.is_valid(now)]:
            del self._grants[grant_id]
            del self._grant_uses[grant_id]

    @staticmethod
    def _to_snapshot(session_id: str, state: _InMemorySessionRecord) -> SessionSnapshot:
        return SessionSnapshot(
            session_id=session_id,
            created_at=state.created_at,
            last_seen_at=state.last_seen_at,
            tainted=state.tainted,
            taint_count=state.taint_count,
            taint_sample=tuple(state.taint_sample),
            taint_entries=tuple(state.taint_entries),
            taint_level=state.taint_level,
        )

    def create_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> None:
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            # Refuse rather than evict: evicting active sessions would enable DoS across callers.
            if len(self._sessions) >= max_sessions:
                raise SessionLimitError(f"Session limit ({max_sessions}) reached; try again later.")
            self._sessions[session_id] = _InMemorySessionRecord(created_at=now, last_seen_at=now)

    def ensure_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> bool:
        validate_operator_session_id(session_id)
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            existing = self._sessions.get(session_id)
            if existing is not None:
                existing.last_seen_at = now
                return False
            if len(self._sessions) >= max_sessions:
                raise SessionLimitError(f"Session limit ({max_sessions}) reached; try again later.")
            self._sessions[session_id] = _InMemorySessionRecord(created_at=now, last_seen_at=now)
            return True

    def has_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> bool:
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            return session_id in self._sessions

    def touch_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> SessionSnapshot | None:
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            state = self._sessions.get(session_id)
            if state is None:
                return None
            state.last_seen_at = now
            return self._to_snapshot(session_id, state)

    def record_taint(
        self,
        session_id: str,
        source: TaintSource,
        formatted_entry: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_taint_sample: int,
        missing_ok: bool = False,
    ) -> tuple[int, tuple[str, ...]] | None:
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            state = self._sessions.get(session_id)
            if state is None:
                if missing_ok:
                    return None
                raise KeyError(f"Unknown session '{session_id}'.")
            if state.taint_sample.maxlen != max_taint_sample:
                state.taint_sample = deque(state.taint_sample, maxlen=max_taint_sample)
            if state.taint_entries.maxlen != max_taint_sample:
                state.taint_entries = deque(state.taint_entries, maxlen=max_taint_sample)
            state.last_seen_at = now
            state.tainted = True
            state.taint_level = max_taint_level(state.taint_level, source.provenance)
            state.taint_count += 1
            state.taint_sample.append(source)
            state.taint_entries.append(formatted_entry)
            return state.taint_count, tuple(state.taint_entries)

    def get_session_snapshot(self, session_id: str) -> SessionSnapshot | None:
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                return None
            return self._to_snapshot(session_id, state)

    def issue_grant(
        self,
        grant: ApprovalGrant,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None:
        self.issue_grants((grant,), now=now, session_ttl_seconds=session_ttl_seconds)

    def issue_grants(
        self,
        grants: Sequence[ApprovalGrant],
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None:
        with self._lock:
            self._prune_sessions_locked(now, session_ttl_seconds)
            # Check every session before storing anything, so a batch is all-or-nothing.
            for grant in grants:
                if grant.session_id not in self._sessions:
                    raise KeyError(f"Unknown session '{grant.session_id}'.")
            self._prune_grants_locked(now)
            for grant in grants:
                self._sessions[grant.session_id].last_seen_at = now
                self._grants[grant.grant_id] = grant
                self._grant_uses[grant.grant_id] = 0

    def list_usable_grants(self, session_id: str, *, now: datetime) -> list[ApprovalGrant]:
        with self._lock:
            return [
                grant
                for grant in self._grants.values()
                if grant.session_id == session_id
                and self._grant_uses.get(grant.grant_id, grant.max_uses) < grant.max_uses
                and grant.is_valid(now)
            ]

    def consume_grant(self, grant_id: str, *, now: datetime) -> bool:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None or not grant.is_valid(now):
                return False
            uses = self._grant_uses.get(grant_id, grant.max_uses)
            if uses >= grant.max_uses:
                return False
            self._grant_uses[grant_id] = uses + 1
            if uses + 1 >= grant.max_uses:
                del self._grants[grant_id]
                del self._grant_uses[grant_id]
            self._prune_grants_locked(now)
            return True

    def restore_grant(self, grant: ApprovalGrant, *, now: datetime) -> bool:
        with self._lock:
            if not grant.is_valid(now) or grant.session_id not in self._sessions:
                return False
            if grant.grant_id in self._grants:
                uses = self._grant_uses.get(grant.grant_id, 0)
                if uses <= 0:
                    return False
                self._grant_uses[grant.grant_id] = uses - 1
                return True
            self._grants[grant.grant_id] = grant
            self._grant_uses[grant.grant_id] = max(0, grant.max_uses - 1)
            return True

    def active_grants_snapshot(self) -> dict[str, ApprovalGrant]:
        with self._lock:
            return dict(self._grants)

    def reserve_call_budget(
        self,
        session_id: str,
        *,
        budget: CallBudgetConfig,
        tool_key: str,
        fallback_tool_name: str | None = None,
        now: datetime,
        observe_only: bool = False,
    ) -> BudgetCheckResult:
        now_us = _dt_to_us(now)
        with self._lock:
            if session_id not in self._sessions:
                return BudgetCheckResult(allowed=False, reason=f"Unknown session '{session_id}'.")
            return self._budgets.reserve(
                session_id,
                budget=budget,
                tool_key=tool_key,
                fallback_tool_name=fallback_tool_name,
                now_us=now_us,
                observe_only=observe_only,
            )

    def close(self) -> None:
        return None

    @property
    def cached_session_count(self) -> int:
        return len(self._sessions)


class SqliteStateStore:
    """
    Fail-closed SQLite state backend persisting sessions, bounded taint history, and grants.

    Uses WAL mode, strict foreign-key cascades, `PRAGMA quick_check` startup verification, schema
    version enforcement, atomic `BEGIN IMMEDIATE` grant consumption, and `0600` file permissions
    on POSIX. Any database corruption, alien schema, symlink target, or closed state raises
    `StateStoreError` instead of resetting state cleanly in memory.
    """

    def __init__(self, db_path: Path | str) -> None:
        raw = str(db_path).strip()
        if not raw:
            raise StateStoreError("State database path must not be empty.")
        self._db_path = Path(raw)
        self._lock = threading.Lock()
        self._closed = False
        self._cached_session_count = 0
        self._conn: sqlite3.Connection | None = None

        self._reject_symlink_targets()
        self._prepare_parent_dir()
        self._conn = self._open_and_verify()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def cached_session_count(self) -> int:
        return self._cached_session_count

    def _sidecar_paths(self) -> tuple[Path, ...]:
        return tuple(Path(f"{self._db_path}{suffix}") for suffix in SQLITE_FILE_SUFFIXES)

    def _reject_symlink_targets(self) -> None:
        for candidate in self._sidecar_paths():
            try:
                if candidate.is_symlink():
                    raise StateStoreError(f"State database path '{candidate}' must not be a symlink.")
            except OSError as exc:
                raise StateStoreError(f"Unable to inspect state database path '{candidate}': {exc}") from exc

    def _prepare_parent_dir(self) -> None:
        try:
            if self._db_path.is_dir():
                raise StateStoreError(f"State database path '{self._db_path}' is a directory.")
            if self._db_path.parent.is_symlink():
                raise StateStoreError(f"State database parent '{self._db_path.parent}' must not be a symlink.")
            # A folder this store creates is private (0700 on POSIX). An existing folder is left as the operator set it.
            self._db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._precreate_private_db_file()
        except OSError as exc:
            raise StateStoreError(f"Failed to prepare directory for '{self._db_path}': {exc}") from exc

    def _precreate_private_db_file(self) -> None:
        """
        Create a new database file as 0600 before SQLite opens it.

        Left to SQLite, the file starts out with the process umask (usually 0644) and only reaches 0600 after
        startup, and anyone who opens it in between keeps a readable handle. SQLite creates the -wal and -shm
        files with the same mode as the database file, so they start out private too.
        """
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._db_path, flags, 0o600)
        except FileExistsError:
            return  # an existing database keeps its file; _enforce_posix_permissions still narrows it to 0600
        os.close(fd)

    def _enforce_posix_permissions(self) -> None:
        if os.name != "posix":
            return
        for candidate in self._sidecar_paths():
            try:
                if candidate.exists() and not candidate.is_symlink():
                    os.chmod(candidate, 0o600)
            except OSError as exc:
                raise StateStoreError(f"Failed to set 0600 permissions on '{candidate}': {exc}") from exc

    @staticmethod
    def _rollback_quietly(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _open_and_verify(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(
                str(self._db_path),
                timeout=10.0,
                isolation_level=None,
                check_same_thread=False,
            )
        except (OSError, sqlite3.Error) as exc:
            raise StateStoreError(f"Failed to open state database '{self._db_path}': {exc}") from exc

        try:
            conn.execute("PRAGMA busy_timeout = 10000")
            qc_rows = conn.execute("PRAGMA quick_check").fetchall()
            if qc_rows != [("ok",)]:
                raise StateStoreError(f"State database '{self._db_path}' failed integrity check: {qc_rows!r}")

            conn.execute("PRAGMA foreign_keys = ON")
            fk_row = conn.execute("PRAGMA foreign_keys").fetchone()
            if fk_row != (1,):
                raise StateStoreError("SQLite foreign key enforcement is unavailable (fail closed).")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA secure_delete = ON")

            self._init_or_verify_schema(conn)
            count_row = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()
            self._cached_session_count = int(count_row[0]) if count_row is not None else 0
            self._enforce_posix_permissions()
            return conn
        except Exception as exc:
            self._rollback_quietly(conn)
            try:
                conn.close()
            except sqlite3.Error:
                pass
            if isinstance(exc, StateStoreError):
                raise
            raise StateStoreError(f"State database initialization failed for '{self._db_path}': {exc}") from exc

    def _init_or_verify_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute("BEGIN IMMEDIATE")
        objects = conn.execute("SELECT type, name, tbl_name FROM sqlite_master").fetchall()
        if not objects:
            for ddl in _SCHEMA_DDL:
                conn.execute(ddl)
            conn.execute(
                "INSERT INTO schema_meta (key, value) VALUES (?, ?)",
                ("schema_version", str(STATE_SCHEMA_VERSION)),
            )
            conn.execute("COMMIT")
            return

        # Every object must be one this module creates. A trigger, view, or extra index would otherwise survive
        # every restart and could keep rewriting taint or grants long after whoever planted it lost access.
        unexpected = sorted(
            f"{kind} '{name}'" for kind, name, table in objects if not _is_expected_object(kind, name, table)
        )
        if unexpected:
            raise StateStoreError(
                f"State database '{self._db_path}' contains objects this authorizer did not create: "
                f"{', '.join(unexpected)}."
            )

        tables = {name for kind, name, _table in objects if kind == "table" and not name.startswith("sqlite_")}
        if "schema_meta" not in tables:
            expected_tables = set(_REQUIRED_SCHEMA_COLUMNS)
            raise StateStoreError(
                f"State database '{self._db_path}' has unexpected tables {sorted(tables)}; "
                f"expected {sorted(expected_tables)}."
            )

        version_row = conn.execute("SELECT value FROM schema_meta WHERE key = ?", ("schema_version",)).fetchone()
        if version_row is None:
            raise StateStoreError(f"Unsupported state schema_version None; expected '{STATE_SCHEMA_VERSION}'.")
        found_version = version_row[0]
        if found_version == "1":
            expected_v1 = set(_V1_SCHEMA_COLUMNS)
            if tables != expected_v1:
                raise StateStoreError(
                    f"State database '{self._db_path}' has unexpected tables {sorted(tables)}; "
                    f"expected {sorted(expected_v1)}."
                )
            self._verify_table_columns(conn, expected_columns=_V1_SCHEMA_COLUMNS)
            conn.execute(
                "ALTER TABLE sessions ADD COLUMN taint_level TEXT NOT NULL DEFAULT 'clean' "
                "CHECK (taint_level IN ('clean', 'workspace', 'external'))"
            )
            conn.execute("UPDATE sessions SET taint_level = CASE WHEN tainted = 1 THEN 'external' ELSE 'clean' END")
            conn.execute(
                "ALTER TABLE session_taints ADD COLUMN provenance TEXT NOT NULL DEFAULT 'external' "
                "CHECK (provenance IN ('workspace', 'external'))"
            )
            conn.execute("ALTER TABLE grants ADD COLUMN scope_path_globs_json TEXT")
            conn.execute(
                "ALTER TABLE grants ADD COLUMN max_taint_level TEXT "
                "CHECK (max_taint_level IS NULL OR max_taint_level IN ('clean', 'workspace', 'external'))"
            )
            for ddl in _V3_BUDGET_DDL:
                conn.execute(ddl)
            conn.execute(
                "UPDATE schema_meta SET value = ? WHERE key = ?",
                (str(STATE_SCHEMA_VERSION), "schema_version"),
            )
        elif found_version == "2":
            expected_v2 = set(_V2_SCHEMA_COLUMNS)
            if tables != expected_v2:
                raise StateStoreError(
                    f"State database '{self._db_path}' has unexpected tables {sorted(tables)}; "
                    f"expected {sorted(expected_v2)}."
                )
            self._verify_table_columns(conn, expected_columns=_V2_SCHEMA_COLUMNS)
            for ddl in _V3_BUDGET_DDL:
                conn.execute(ddl)
            conn.execute(
                "UPDATE schema_meta SET value = ? WHERE key = ?",
                (str(STATE_SCHEMA_VERSION), "schema_version"),
            )
        elif found_version == str(STATE_SCHEMA_VERSION):
            expected_tables = set(_REQUIRED_SCHEMA_COLUMNS)
            if tables != expected_tables:
                raise StateStoreError(
                    f"State database '{self._db_path}' has unexpected tables {sorted(tables)}; "
                    f"expected {sorted(expected_tables)}."
                )
        else:
            raise StateStoreError(
                f"Unsupported state schema_version {found_version!r}; expected '{STATE_SCHEMA_VERSION}'."
            )

        self._verify_table_columns(conn)
        conn.execute("COMMIT")

    @staticmethod
    def _verify_table_columns(
        conn: sqlite3.Connection,
        *,
        expected_columns: dict[str, frozenset[str]] = _REQUIRED_SCHEMA_COLUMNS,
    ) -> None:
        pragma_queries = (
            ("schema_meta", "PRAGMA table_info(schema_meta)"),
            ("sessions", "PRAGMA table_info(sessions)"),
            ("session_taints", "PRAGMA table_info(session_taints)"),
            ("grants", "PRAGMA table_info(grants)"),
            ("session_call_budgets", "PRAGMA table_info(session_call_budgets)"),
            ("session_tool_budgets", "PRAGMA table_info(session_tool_budgets)"),
            ("session_burst_calls", "PRAGMA table_info(session_burst_calls)"),
        )
        for table_name, pragma_sql in pragma_queries:
            if table_name not in expected_columns:
                continue
            cols = {row[1] for row in conn.execute(pragma_sql).fetchall()}
            expected = expected_columns[table_name]
            if not expected <= cols:
                missing = sorted(expected - cols)
                raise StateStoreError(f"State table '{table_name}' is missing required columns: {missing}")

    def _require_open(self) -> sqlite3.Connection:
        if self._closed or self._conn is None:
            raise StateStoreError("Authorizer state store is closed.")
        return self._conn

    @contextmanager
    def _read_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._require_open()
        try:
            yield conn
        except sqlite3.Error as exc:
            raise StateStoreError(f"State database read failed: {exc}") from exc

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._require_open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except (StateStoreError, KeyError, SessionLimitError, _BudgetExceededRollback):
            self._rollback_quietly(conn)
            raise
        except (sqlite3.Error, OSError) as exc:
            self._rollback_quietly(conn)
            raise StateStoreError(f"State database write failed: {exc}") from exc
        self._enforce_posix_permissions()

    @staticmethod
    def _prune_sessions_conn(conn: sqlite3.Connection, now: datetime, session_ttl_seconds: int | None) -> int:
        if session_ttl_seconds is None:
            return 0
        cutoff_us = _dt_to_us(now - timedelta(seconds=session_ttl_seconds))
        cur = conn.execute("DELETE FROM sessions WHERE last_seen_at_us < ?", (cutoff_us,))
        return max(0, cur.rowcount)

    @staticmethod
    def _load_snapshot_conn(conn: sqlite3.Connection, session_id: str) -> SessionSnapshot | None:
        row = conn.execute(
            "SELECT created_at_us, last_seen_at_us, tainted, taint_count, taint_level "
            "FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        taint_rows = conn.execute(
            "SELECT source_type, origin, recorded_at_us, formatted_entry, provenance "
            "FROM session_taints WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        sample = tuple(
            TaintSource(
                source_type=r[0],
                origin=r[1],
                recorded_at=_us_to_dt(r[2]),
                provenance=TaintLevel(str(r[4])),
            )
            for r in taint_rows
        )
        entries = tuple(r[3] for r in taint_rows)
        return SessionSnapshot(
            session_id=session_id,
            created_at=_us_to_dt(row[0]),
            last_seen_at=_us_to_dt(row[1]),
            tainted=bool(row[2]),
            taint_count=int(row[3]),
            taint_sample=sample,
            taint_entries=entries,
            taint_level=TaintLevel(str(row[4])),
        )

    def create_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> None:
        now_us = _dt_to_us(now)
        with self._lock:
            with self._write_tx() as conn:
                self._prune_sessions_conn(conn, now, session_ttl_seconds)
                count_row = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()
                active = int(count_row[0]) if count_row is not None else 0
                if active >= max_sessions:
                    raise SessionLimitError(f"Session limit ({max_sessions}) reached; try again later.")
                conn.execute(
                    "INSERT INTO sessions "
                    "(session_id, created_at_us, last_seen_at_us, tainted, taint_count, taint_level) "
                    "VALUES (?, ?, ?, 0, 0, 'clean')",
                    (session_id, now_us, now_us),
                )
            self._cached_session_count = active + 1

    def ensure_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_sessions: int,
    ) -> bool:
        validate_operator_session_id(session_id)
        now_us = _dt_to_us(now)
        with self._lock:
            with self._write_tx() as conn:
                self._prune_sessions_conn(conn, now, session_ttl_seconds)
                existing = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
                count_row = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()
                active = int(count_row[0]) if count_row is not None else 0
                if existing is not None:
                    conn.execute(
                        "UPDATE sessions SET last_seen_at_us = ? WHERE session_id = ?",
                        (now_us, session_id),
                    )
                    created = False
                else:
                    if active >= max_sessions:
                        raise SessionLimitError(f"Session limit ({max_sessions}) reached; try again later.")
                    conn.execute(
                        "INSERT INTO sessions "
                        "(session_id, created_at_us, last_seen_at_us, tainted, taint_count, taint_level) "
                        "VALUES (?, ?, ?, 0, 0, 'clean')",
                        (session_id, now_us, now_us),
                    )
                    active += 1
                    created = True
            self._cached_session_count = active
            return created

    def has_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> bool:
        with self._lock:
            if session_ttl_seconds is not None:
                with self._write_tx() as conn:
                    pruned = self._prune_sessions_conn(conn, now, session_ttl_seconds)
                    row = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
                if pruned > 0:
                    self._cached_session_count = max(0, self._cached_session_count - pruned)
                return row is not None
            with self._read_tx() as conn:
                row = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
                return row is not None

    def touch_session(
        self,
        session_id: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> SessionSnapshot | None:
        now_us = _dt_to_us(now)
        with self._lock:
            with self._write_tx() as conn:
                pruned = self._prune_sessions_conn(conn, now, session_ttl_seconds)
                snapshot = self._load_snapshot_conn(conn, session_id)
                if snapshot is not None:
                    conn.execute("UPDATE sessions SET last_seen_at_us = ? WHERE session_id = ?", (now_us, session_id))
            if pruned > 0:
                self._cached_session_count = max(0, self._cached_session_count - pruned)
            return snapshot

    def record_taint(
        self,
        session_id: str,
        source: TaintSource,
        formatted_entry: str,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
        max_taint_sample: int,
        missing_ok: bool = False,
    ) -> tuple[int, tuple[str, ...]] | None:
        now_us = _dt_to_us(now)
        recorded_us = _dt_to_us(source.recorded_at)
        with self._lock:
            with self._write_tx() as conn:
                pruned = self._prune_sessions_conn(conn, now, session_ttl_seconds)
                existing_row = conn.execute(
                    "SELECT taint_level FROM sessions WHERE session_id = ?", (session_id,)
                ).fetchone()
                if existing_row is None:
                    if not missing_ok:
                        raise KeyError(f"Unknown session '{session_id}'.")
                    result: tuple[int, tuple[str, ...]] | None = None
                else:
                    next_level = max_taint_level(TaintLevel(str(existing_row[0])), source.provenance)
                    conn.execute(
                        "INSERT INTO session_taints "
                        "(session_id, source_type, origin, recorded_at_us, formatted_entry, provenance) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            session_id,
                            source.source_type,
                            source.origin,
                            recorded_us,
                            formatted_entry,
                            source.provenance.value,
                        ),
                    )
                    conn.execute(
                        "UPDATE sessions SET last_seen_at_us = ?, tainted = 1, "
                        "taint_count = taint_count + 1, taint_level = ? WHERE session_id = ?",
                        (now_us, next_level.value, session_id),
                    )
                    conn.execute(
                        "DELETE FROM session_taints WHERE session_id = ? "
                        "AND id NOT IN (SELECT id FROM session_taints WHERE session_id = ? ORDER BY id DESC LIMIT ?)",
                        (session_id, session_id, max_taint_sample),
                    )
                    count_row = conn.execute(
                        "SELECT taint_count FROM sessions WHERE session_id = ?", (session_id,)
                    ).fetchone()
                    taint_count = int(count_row[0]) if count_row is not None else 0
                    entries = tuple(
                        row[0]
                        for row in conn.execute(
                            "SELECT formatted_entry FROM session_taints WHERE session_id = ? ORDER BY id ASC",
                            (session_id,),
                        ).fetchall()
                    )
                    result = (taint_count, entries)
            if pruned > 0:
                self._cached_session_count = max(0, self._cached_session_count - pruned)
            return result

    def get_session_snapshot(self, session_id: str) -> SessionSnapshot | None:
        with self._lock, self._read_tx() as conn:
            return self._load_snapshot_conn(conn, session_id)

    def issue_grant(
        self,
        grant: ApprovalGrant,
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None:
        self.issue_grants((grant,), now=now, session_ttl_seconds=session_ttl_seconds)

    def issue_grants(
        self,
        grants: Sequence[ApprovalGrant],
        *,
        now: datetime,
        session_ttl_seconds: int | None,
    ) -> None:
        now_us = _dt_to_us(now)
        # One write transaction: a KeyError or database error rolls back every grant in the batch.
        with self._lock:
            with self._write_tx() as conn:
                pruned = self._prune_sessions_conn(conn, now, session_ttl_seconds)
                for grant in grants:
                    exists = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (grant.session_id,)).fetchone()
                    if exists is None:
                        raise KeyError(f"Unknown session '{grant.session_id}'.")
                conn.execute("DELETE FROM grants WHERE expires_at_us <= ?", (now_us,))
                for grant in grants:
                    conn.execute(
                        "UPDATE sessions SET last_seen_at_us = ? WHERE session_id = ?",
                        (now_us, grant.session_id),
                    )
                    scope_json = (
                        canonical_json_value(list(grant.scope_path_globs))
                        if grant.scope_path_globs is not None
                        else None
                    )
                    max_level_str = grant.max_taint_level.value if grant.max_taint_level is not None else None
                    conn.execute(
                        "INSERT INTO grants (grant_id, session_id, tool_name, mcp_server, mcp_method, "
                        "arguments_json, approved_by, expires_at_us, max_uses, uses, "
                        "scope_path_globs_json, max_taint_level) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                        (
                            grant.grant_id,
                            grant.session_id,
                            grant.tool_name,
                            grant.mcp_server,
                            grant.mcp_method,
                            grant.arguments_json,
                            grant.approved_by,
                            _dt_to_us(grant.expires_at),
                            grant.max_uses,
                            scope_json,
                            max_level_str,
                        ),
                    )
            if pruned > 0:
                self._cached_session_count = max(0, self._cached_session_count - pruned)

    @staticmethod
    def _decode_scope_globs(raw_json: object) -> tuple[str, ...] | None:
        if raw_json is None:
            return None
        try:
            parsed = strict_json_loads(str(raw_json))
        except (StrictJsonError, ValueError) as exc:
            raise StateStoreError(f"Corrupt grant scope_path_globs_json: {exc}") from exc
        if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
            raise StateStoreError("Corrupt grant scope_path_globs_json: expected list of strings.")
        return tuple(parsed)

    @staticmethod
    def _row_to_grant(row: tuple[Any, ...]) -> ApprovalGrant:
        scope_globs = SqliteStateStore._decode_scope_globs(row[9])
        max_level = None if row[10] is None else TaintLevel(str(row[10]))
        return ApprovalGrant(
            grant_id=str(row[0]),
            session_id=str(row[1]),
            tool_name=str(row[2]),
            mcp_server=None if row[3] is None else str(row[3]),
            mcp_method=None if row[4] is None else str(row[4]),
            arguments_json=str(row[5]),
            approved_by=str(row[6]),
            expires_at=_us_to_dt(int(row[7])),
            max_uses=int(row[8]),
            scope_path_globs=scope_globs,
            max_taint_level=max_level,
        )

    def list_usable_grants(self, session_id: str, *, now: datetime) -> list[ApprovalGrant]:
        now_us = _dt_to_us(now)
        with self._lock, self._read_tx() as conn:
            rows = conn.execute(
                "SELECT grant_id, session_id, tool_name, mcp_server, mcp_method, "
                "arguments_json, approved_by, expires_at_us, max_uses, scope_path_globs_json, max_taint_level "
                "FROM grants WHERE session_id = ? AND uses < max_uses AND expires_at_us > ? "
                "ORDER BY rowid ASC",
                (session_id, now_us),
            ).fetchall()
            return [self._row_to_grant(row) for row in rows]

    def consume_grant(self, grant_id: str, *, now: datetime) -> bool:
        now_us = _dt_to_us(now)
        with self._lock, self._write_tx() as conn:
            cur = conn.execute(
                "UPDATE grants SET uses = uses + 1 WHERE grant_id = ? AND uses < max_uses AND expires_at_us > ?",
                (grant_id, now_us),
            )
            consumed = cur.rowcount == 1
            # Spent and expired grants can never authorize anything again, so do not keep their exact approved
            # arguments and approver on disk until the session expires.
            conn.execute("DELETE FROM grants WHERE uses >= max_uses OR expires_at_us <= ?", (now_us,))
            return consumed

    def restore_grant(self, grant: ApprovalGrant, *, now: datetime) -> bool:
        now_us = _dt_to_us(now)
        expires_us = _dt_to_us(grant.expires_at)
        if expires_us <= now_us:
            return False
        with self._lock, self._write_tx() as conn:
            cur = conn.execute(
                "UPDATE grants SET uses = uses - 1 WHERE grant_id = ? AND uses > 0 AND expires_at_us > ?",
                (grant.grant_id, now_us),
            )
            if cur.rowcount == 1:
                return True
            if conn.execute("SELECT 1 FROM grants WHERE grant_id = ?", (grant.grant_id,)).fetchone() is not None:
                return False  # still stored with no uses spent: nothing of ours to give back
            if conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (grant.session_id,)).fetchone() is None:
                return False
            # consume_grant deleted it when the last use was spent: re-create it with exactly that one use back.
            scope_json = (
                canonical_json_value(list(grant.scope_path_globs)) if grant.scope_path_globs is not None else None
            )
            max_level_str = grant.max_taint_level.value if grant.max_taint_level is not None else None
            conn.execute(
                "INSERT INTO grants (grant_id, session_id, tool_name, mcp_server, mcp_method, "
                "arguments_json, approved_by, expires_at_us, max_uses, uses, "
                "scope_path_globs_json, max_taint_level) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    grant.grant_id,
                    grant.session_id,
                    grant.tool_name,
                    grant.mcp_server,
                    grant.mcp_method,
                    grant.arguments_json,
                    grant.approved_by,
                    expires_us,
                    grant.max_uses,
                    max(0, grant.max_uses - 1),
                    scope_json,
                    max_level_str,
                ),
            )
            return True

    def active_grants_snapshot(self) -> dict[str, ApprovalGrant]:
        with self._lock, self._read_tx() as conn:
            rows = conn.execute(
                "SELECT grant_id, session_id, tool_name, mcp_server, mcp_method, "
                "arguments_json, approved_by, expires_at_us, max_uses, scope_path_globs_json, max_taint_level "
                "FROM grants ORDER BY rowid ASC"
            ).fetchall()
            return {grant.grant_id: grant for grant in (self._row_to_grant(row) for row in rows)}

    def reserve_call_budget(
        self,
        session_id: str,
        *,
        budget: CallBudgetConfig,
        tool_key: str,
        fallback_tool_name: str | None = None,
        now: datetime,
        observe_only: bool = False,
    ) -> BudgetCheckResult:
        if not budget.is_active:
            return BudgetCheckResult(allowed=True)
        now_us = _dt_to_us(now)
        matched_tool_key, tool_limit = budget.resolve_tool_limit(tool_key, fallback_tool_name=fallback_tool_name)
        burst_window_us = budget.burst_window_us

        with self._lock:
            try:
                with self._write_tx() as conn:
                    exists = conn.execute(
                        "SELECT 1 FROM sessions WHERE session_id = ?",
                        (session_id,),
                    ).fetchone()
                    if exists is None:
                        return BudgetCheckResult(allowed=False, reason=f"Unknown session '{session_id}'.")

                    if not observe_only:
                        total_calls = 0
                        tool_calls = 0
                        burst_calls = 0
                        if budget.max_tool_calls_per_session is not None:
                            conn.execute(
                                "INSERT OR IGNORE INTO session_call_budgets (session_id, total_calls) VALUES (?, 0)",
                                (session_id,),
                            )
                            cur = conn.execute(
                                "UPDATE session_call_budgets SET total_calls = total_calls + 1 "
                                "WHERE session_id = ? AND total_calls < ?",
                                (session_id, budget.max_tool_calls_per_session),
                            )
                            row = conn.execute(
                                "SELECT total_calls FROM session_call_budgets WHERE session_id = ?",
                                (session_id,),
                            ).fetchone()
                            total_calls = int(row[0]) if row is not None else 0
                            if cur.rowcount != 1:
                                raise _BudgetExceededRollback(
                                    BudgetCheckResult(
                                        allowed=False,
                                        exceeded_kind="session_total",
                                        rule_id="budget.session_total_exceeded",
                                        reason=(
                                            f"Session call budget exceeded "
                                            f"({total_calls}/{budget.max_tool_calls_per_session} total calls used)."
                                        ),
                                        session_calls=total_calls,
                                        limit=budget.max_tool_calls_per_session,
                                    )
                                )

                        if matched_tool_key is not None and tool_limit is not None:
                            conn.execute(
                                "INSERT OR IGNORE INTO session_tool_budgets "
                                "(session_id, tool_key, call_count) VALUES (?, ?, 0)",
                                (session_id, matched_tool_key),
                            )
                            cur = conn.execute(
                                "UPDATE session_tool_budgets SET call_count = call_count + 1 "
                                "WHERE session_id = ? AND tool_key = ? AND call_count < ?",
                                (session_id, matched_tool_key, tool_limit),
                            )
                            row = conn.execute(
                                "SELECT call_count FROM session_tool_budgets WHERE session_id = ? AND tool_key = ?",
                                (session_id, matched_tool_key),
                            ).fetchone()
                            tool_calls = int(row[0]) if row is not None else 0
                            if cur.rowcount != 1:
                                raise _BudgetExceededRollback(
                                    BudgetCheckResult(
                                        allowed=False,
                                        exceeded_kind="per_tool",
                                        rule_id="budget.tool_limit_exceeded",
                                        reason=(
                                            f"Per-tool call budget exceeded for '{matched_tool_key}' "
                                            f"({tool_calls}/{tool_limit} calls used)."
                                        ),
                                        session_calls=total_calls,
                                        tool_calls=tool_calls,
                                        limit=tool_limit,
                                        tool_key=matched_tool_key,
                                    )
                                )

                        if burst_window_us is not None and budget.max_calls_per_burst_window is not None:
                            cutoff_us = now_us - burst_window_us
                            conn.execute(
                                "DELETE FROM session_burst_calls WHERE session_id = ? AND called_at_us <= ?",
                                (session_id, cutoff_us),
                            )
                            burst_row = conn.execute(
                                "SELECT COUNT(*) FROM session_burst_calls WHERE session_id = ?",
                                (session_id,),
                            ).fetchone()
                            burst_calls = int(burst_row[0]) if burst_row is not None else 0
                            if burst_calls >= budget.max_calls_per_burst_window:
                                raise _BudgetExceededRollback(
                                    BudgetCheckResult(
                                        allowed=False,
                                        exceeded_kind="burst_window",
                                        rule_id="budget.burst_limit_exceeded",
                                        reason=(
                                            f"Call burst limit exceeded "
                                            f"({burst_calls}/{budget.max_calls_per_burst_window} calls within "
                                            f"{budget.burst_window_seconds}s window)."
                                        ),
                                        session_calls=total_calls,
                                        tool_calls=tool_calls,
                                        burst_calls=burst_calls,
                                        limit=budget.max_calls_per_burst_window,
                                    )
                                )
                            conn.execute(
                                "INSERT INTO session_burst_calls (session_id, called_at_us) VALUES (?, ?)",
                                (session_id, now_us),
                            )
                            burst_calls += 1

                        return BudgetCheckResult(
                            allowed=True,
                            session_calls=total_calls,
                            tool_calls=tool_calls,
                            burst_calls=burst_calls,
                            tool_key=matched_tool_key,
                        )

                    # Observe mode: inspect current counters BEFORE incrementing, then increment unconditionally.
                    exceeded_kind: BudgetExceededKind | None = None
                    rule_id: str | None = None
                    reason = ""
                    exceeded_limit: int | None = None

                    current_total = 0
                    if budget.max_tool_calls_per_session is not None:
                        trow = conn.execute(
                            "SELECT total_calls FROM session_call_budgets WHERE session_id = ?",
                            (session_id,),
                        ).fetchone()
                        current_total = int(trow[0]) if trow is not None else 0
                        if current_total >= budget.max_tool_calls_per_session:
                            exceeded_kind = "session_total"
                            rule_id = "budget.session_total_exceeded"
                            exceeded_limit = budget.max_tool_calls_per_session
                            reason = (
                                f"Session call budget exceeded ({current_total}/{exceeded_limit} total calls used)."
                            )

                    current_tool = 0
                    if matched_tool_key is not None and tool_limit is not None:
                        prow = conn.execute(
                            "SELECT call_count FROM session_tool_budgets WHERE session_id = ? AND tool_key = ?",
                            (session_id, matched_tool_key),
                        ).fetchone()
                        current_tool = int(prow[0]) if prow is not None else 0
                        if exceeded_kind is None and current_tool >= tool_limit:
                            exceeded_kind = "per_tool"
                            rule_id = "budget.tool_limit_exceeded"
                            exceeded_limit = tool_limit
                            reason = (
                                f"Per-tool call budget exceeded for '{matched_tool_key}' "
                                f"({current_tool}/{tool_limit} calls used)."
                            )

                    current_burst = 0
                    if burst_window_us is not None and budget.max_calls_per_burst_window is not None:
                        cutoff_us = now_us - burst_window_us
                        conn.execute(
                            "DELETE FROM session_burst_calls WHERE session_id = ? AND called_at_us <= ?",
                            (session_id, cutoff_us),
                        )
                        brow = conn.execute(
                            "SELECT COUNT(*) FROM session_burst_calls WHERE session_id = ?",
                            (session_id,),
                        ).fetchone()
                        current_burst = int(brow[0]) if brow is not None else 0
                        if exceeded_kind is None and current_burst >= budget.max_calls_per_burst_window:
                            exceeded_kind = "burst_window"
                            rule_id = "budget.burst_limit_exceeded"
                            exceeded_limit = budget.max_calls_per_burst_window
                            reason = (
                                f"Call burst limit exceeded "
                                f"({current_burst}/{exceeded_limit} calls within "
                                f"{budget.burst_window_seconds}s window)."
                            )

                    if budget.max_tool_calls_per_session is not None:
                        conn.execute(
                            "INSERT OR IGNORE INTO session_call_budgets (session_id, total_calls) VALUES (?, 0)",
                            (session_id,),
                        )
                        conn.execute(
                            "UPDATE session_call_budgets SET total_calls = total_calls + 1 WHERE session_id = ?",
                            (session_id,),
                        )
                        current_total += 1
                    if matched_tool_key is not None:
                        conn.execute(
                            "INSERT OR IGNORE INTO session_tool_budgets "
                            "(session_id, tool_key, call_count) VALUES (?, ?, 0)",
                            (session_id, matched_tool_key),
                        )
                        conn.execute(
                            "UPDATE session_tool_budgets SET call_count = call_count + 1 "
                            "WHERE session_id = ? AND tool_key = ?",
                            (session_id, matched_tool_key),
                        )
                        current_tool += 1
                    if burst_window_us is not None:
                        conn.execute(
                            "INSERT INTO session_burst_calls (session_id, called_at_us) VALUES (?, ?)",
                            (session_id, now_us),
                        )
                        current_burst += 1

                    return BudgetCheckResult(
                        allowed=(exceeded_kind is None),
                        exceeded_kind=exceeded_kind,
                        rule_id=rule_id,
                        reason=reason,
                        session_calls=current_total,
                        tool_calls=current_tool,
                        burst_calls=current_burst,
                        limit=exceeded_limit,
                        tool_key=matched_tool_key,
                    )
            except _BudgetExceededRollback as rolled_back:
                return rolled_back.result

    def owned_files(self) -> tuple[OwnedFile, ...]:
        """The database and the journal files SQLite keeps beside it, for the path guard to protect."""
        return ((self._db_path, SQLITE_FILE_SUFFIXES),)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def __enter__(self) -> SqliteStateStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
