"""
Shared stdlib-only call budget configuration and in-memory enforcement for Airlock and Gateway.

Strict DAG & bare-venv invariant: imports ONLY from the Python standard library.
Zero Pydantic imports, zero explicit `Any`.
"""

from __future__ import annotations

import math
import re
import threading
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

type BudgetExceededKind = Literal["session_total", "per_tool", "burst_window"]

_OPERATOR_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def validate_operator_session_id(session_id: object) -> str:
    """Validate an operator-supplied session ID (CLI/config only; never client-chosen)."""
    if not isinstance(session_id, str):
        raise ValueError("Operator session_id must be a string.")
    stripped = session_id.strip()
    if not stripped or stripped != session_id or not _OPERATOR_SESSION_ID_RE.fullmatch(stripped):
        raise ValueError("Operator session_id must match ^[A-Za-z0-9._:-]{1,128}$ with no whitespace.")
    return stripped


def _require_positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer (>= 1).")
    return value


@dataclass(frozen=True)
class CallBudgetConfig:
    """Call rate and volume limits shared across Airlock and Gateway."""

    max_tool_calls_per_session: int | None = None
    max_calls_per_tool: Mapping[str, int] = field(default_factory=dict)
    burst_window_seconds: float | None = None
    max_calls_per_burst_window: int | None = None

    def __post_init__(self) -> None:
        if self.max_tool_calls_per_session is not None:
            _require_positive_int(self.max_tool_calls_per_session, "max_tool_calls_per_session")

        if not isinstance(self.max_calls_per_tool, Mapping):
            raise ValueError("max_calls_per_tool must be a mapping of tool key -> positive integer.")
        normalized_tools: dict[str, int] = {}
        for raw_key, raw_limit in self.max_calls_per_tool.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                raise ValueError("Every key in max_calls_per_tool must be a non-empty string.")
            clean_key = raw_key.strip()
            limit = _require_positive_int(raw_limit, f"max_calls_per_tool[{clean_key!r}]")
            normalized_tools[clean_key] = limit
        object.__setattr__(self, "max_calls_per_tool", normalized_tools)

        if (self.burst_window_seconds is None) != (self.max_calls_per_burst_window is None):
            raise ValueError("burst_window_seconds and max_calls_per_burst_window must be set together.")

        if self.burst_window_seconds is not None:
            raw_sec = self.burst_window_seconds
            if isinstance(raw_sec, bool) or not isinstance(raw_sec, int | float):
                raise ValueError("burst_window_seconds must be a finite positive number.")
            sec = float(raw_sec)
            if not math.isfinite(sec) or sec <= 0.0:
                raise ValueError("burst_window_seconds must be a finite positive number.")
            object.__setattr__(self, "burst_window_seconds", sec)

        if self.max_calls_per_burst_window is not None:
            _require_positive_int(self.max_calls_per_burst_window, "max_calls_per_burst_window")

    @property
    def is_active(self) -> bool:
        """True when at least one session, per-tool, or burst budget is configured."""
        return (
            self.max_tool_calls_per_session is not None
            or bool(self.max_calls_per_tool)
            or self.max_calls_per_burst_window is not None
        )

    @property
    def burst_window_us(self) -> int | None:
        """Configured burst window converted to microseconds (minimum 1 us)."""
        if self.burst_window_seconds is None:
            return None
        return max(1, round(self.burst_window_seconds * 1_000_000))

    def resolve_tool_limit(
        self, tool_key: str, *, fallback_tool_name: str | None = None
    ) -> tuple[str | None, int | None]:
        """Return `(matched_key, limit)` checking `tool_key` first and optional `fallback_tool_name` second."""
        if tool_key in self.max_calls_per_tool:
            return tool_key, self.max_calls_per_tool[tool_key]
        if fallback_tool_name is not None and fallback_tool_name in self.max_calls_per_tool:
            return fallback_tool_name, self.max_calls_per_tool[fallback_tool_name]
        return None, None


@dataclass(frozen=True)
class BudgetCheckResult:
    """Atomic budget check/reservation outcome."""

    allowed: bool
    exceeded_kind: BudgetExceededKind | None = None
    rule_id: str | None = None
    reason: str = ""
    session_calls: int = 0
    tool_calls: int = 0
    burst_calls: int = 0
    limit: int | None = None
    tool_key: str | None = None


@dataclass
class _SessionBudgetState:
    total_calls: int = 0
    per_tool_calls: dict[str, int] = field(default_factory=dict)
    burst_timestamps_us: deque[int] = field(default_factory=deque)


class InMemoryBudgetTracker:
    """
    Thread-safe in-memory call budget tracker shared by Airlock and `InMemoryStateStore`.

    Known limit: counters live only in process memory and reset when the proxy process restarts
    unless backed by a persistent state store such as `SqliteStateStore`.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, _SessionBudgetState] = {}

    def evict_session(self, session_id: str) -> None:
        """Drop accumulated in-memory counters for `session_id`."""
        with self._lock:
            self._sessions.pop(session_id, None)

    def reserve(
        self,
        session_id: str,
        *,
        budget: CallBudgetConfig,
        tool_key: str,
        fallback_tool_name: str | None = None,
        now_us: int,
        observe_only: bool = False,
    ) -> BudgetCheckResult:
        """
        Atomically check and reserve one call against `budget`.

        When `observe_only` is False, any exceeded limit leaves all counters unchanged and returns
        `allowed=False`. When `observe_only` is True, counters still increment while returning
        `allowed=False` with the first exceeded limit details so callers can log `observed_budget_exceeded`.
        """
        if not budget.is_active:
            return BudgetCheckResult(allowed=True)

        matched_tool_key, tool_limit = budget.resolve_tool_limit(tool_key, fallback_tool_name=fallback_tool_name)
        burst_window_us = budget.burst_window_us

        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = _SessionBudgetState()
                self._sessions[session_id] = state

            if burst_window_us is not None:
                cutoff_us = now_us - burst_window_us
                while state.burst_timestamps_us and state.burst_timestamps_us[0] <= cutoff_us:
                    state.burst_timestamps_us.popleft()

            current_total = state.total_calls
            current_tool = state.per_tool_calls.get(matched_tool_key, 0) if matched_tool_key is not None else 0
            current_burst = len(state.burst_timestamps_us)

            exceeded_kind: BudgetExceededKind | None = None
            rule_id: str | None = None
            reason = ""
            exceeded_limit: int | None = None

            if budget.max_tool_calls_per_session is not None and current_total >= budget.max_tool_calls_per_session:
                exceeded_kind = "session_total"
                rule_id = "budget.session_total_exceeded"
                exceeded_limit = budget.max_tool_calls_per_session
                reason = f"Session call budget exceeded ({current_total}/{exceeded_limit} total calls used)."
            elif matched_tool_key is not None and tool_limit is not None and current_tool >= tool_limit:
                exceeded_kind = "per_tool"
                rule_id = "budget.tool_limit_exceeded"
                exceeded_limit = tool_limit
                reason = (
                    f"Per-tool call budget exceeded for '{matched_tool_key}' ({current_tool}/{tool_limit} calls used)."
                )
            elif budget.max_calls_per_burst_window is not None and current_burst >= budget.max_calls_per_burst_window:
                exceeded_kind = "burst_window"
                rule_id = "budget.burst_limit_exceeded"
                exceeded_limit = budget.max_calls_per_burst_window
                reason = (
                    f"Call burst limit exceeded ({current_burst}/{exceeded_limit} calls within "
                    f"{budget.burst_window_seconds}s window)."
                )

            if exceeded_kind is not None and not observe_only:
                return BudgetCheckResult(
                    allowed=False,
                    exceeded_kind=exceeded_kind,
                    rule_id=rule_id,
                    reason=reason,
                    session_calls=current_total,
                    tool_calls=current_tool,
                    burst_calls=current_burst,
                    limit=exceeded_limit,
                    tool_key=matched_tool_key,
                )

            state.total_calls += 1
            if matched_tool_key is not None:
                state.per_tool_calls[matched_tool_key] = current_tool + 1
            if burst_window_us is not None:
                state.burst_timestamps_us.append(now_us)

            return BudgetCheckResult(
                allowed=(exceeded_kind is None),
                exceeded_kind=exceeded_kind,
                rule_id=rule_id,
                reason=reason,
                session_calls=state.total_calls,
                tool_calls=state.per_tool_calls.get(matched_tool_key, 0) if matched_tool_key is not None else 0,
                burst_calls=len(state.burst_timestamps_us),
                limit=exceeded_limit,
                tool_key=matched_tool_key,
            )
