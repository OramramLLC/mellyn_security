"""Redaction-safe, stdlib-only operational telemetry for the Mellyn Security Authorizer.

Every metric uses strictly closed-enum labels (decision, risk tier, role, rejection reason). Untrusted
identifiers (`session_id`, `tool_name`, arguments, origins, file paths, or canary tokens) are excluded
by construction so `/v1/metrics` scrapes can never leak sensitive values or suffer cardinality DoS.
"""

from __future__ import annotations

import bisect
import math
import threading
import time
from dataclasses import dataclass

DECISION_LABELS: tuple[str, ...] = ("allow", "require_approval", "deny")
RISK_TIER_LABELS: tuple[str, ...] = ("low", "medium", "high", "critical")
REJECTION_REASONS: tuple[str, ...] = (
    "agent_queue_full",
    "approver_queue_full",
    "queue_timeout",
    "queue_closing",
    "session_limit",
    "state_store_unavailable",
    "auth_unconfigured",
    "auth_missing",
    "auth_forbidden",
)
LATENCY_BUCKETS_MS: tuple[float, ...] = (
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
)
_BUCKET_LABELS: tuple[str, ...] = tuple(f"{bound:g}" for bound in LATENCY_BUCKETS_MS) + ("+Inf",)

_DECISION_SET = frozenset(DECISION_LABELS)
_RISK_TIER_SET = frozenset(RISK_TIER_LABELS)
_REJECTION_SET = frozenset(REJECTION_REASONS)


@dataclass(frozen=True)
class HistogramSnapshot:
    """Immutable cumulative latency histogram snapshot in milliseconds."""

    buckets: tuple[tuple[str, int], ...]
    count: int
    sum_ms: float


@dataclass(frozen=True)
class TelemetrySnapshot:
    """Point-in-time operational snapshot of Authorizer queues, sessions, decisions, and latency."""

    uptime_seconds: float
    agent_in_flight: int
    max_agent_in_flight: int
    approver_in_flight: int
    max_approver_in_flight: int
    active_sessions: int | None
    max_sessions: int
    ledger_segment_index: int
    ledger_rotations: int
    decisions: tuple[tuple[str, str, int], ...]
    sessions_created: int
    taints_recorded: int
    grants_issued: int
    rejections: tuple[tuple[str, int], ...]
    queue_wait_ms: HistogramSnapshot
    authorize_duration_ms: HistogramSnapshot
    ledger_append_ms: HistogramSnapshot
    ledger_rotation_deferrals: int = 0
    durable_audit: bool = False
    audit_signed: bool = False
    audit_checkpointed: bool = False


class _FixedHistogram:
    """O(log B) fixed-bucket millisecond histogram protected by its owning collector lock."""

    def __init__(self) -> None:
        self._counts = [0] * (len(LATENCY_BUCKETS_MS) + 1)
        self._total_count = 0
        self._sum_ms = 0.0

    def observe(self, ms: float) -> None:
        if isinstance(ms, bool) or not math.isfinite(ms):
            return
        value = 0.0 if ms < 0.0 else float(ms)
        idx = bisect.bisect_left(LATENCY_BUCKETS_MS, value)
        self._counts[idx] += 1
        self._total_count += 1
        self._sum_ms += value

    def snapshot(self) -> HistogramSnapshot:
        cumulative = 0
        pairs: list[tuple[str, int]] = []
        for label, count in zip(_BUCKET_LABELS, self._counts, strict=True):
            cumulative += count
            pairs.append((label, cumulative))
        return HistogramSnapshot(
            buckets=tuple(pairs),
            count=self._total_count,
            sum_ms=self._sum_ms,
        )


class AuthorizerTelemetry:
    """Thread-safe closed-enum operational metrics collector for `mellyn.api`."""

    def __init__(self, *, now_fn: object | None = None) -> None:
        del now_fn  # reserved cleanly for future monotonic override; keep signature minimal
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self._decisions: dict[tuple[str, str], int] = {
            (decision, tier): 0 for decision in DECISION_LABELS for tier in RISK_TIER_LABELS
        }
        self._rejections: dict[str, int] = dict.fromkeys(REJECTION_REASONS, 0)
        self._sessions_created = 0
        self._taints_recorded = 0
        self._grants_issued = 0
        self._queue_wait_ms = _FixedHistogram()
        self._authorize_duration_ms = _FixedHistogram()
        self._ledger_append_ms = _FixedHistogram()

    def record_decision(self, decision: str, risk_tier: str) -> None:
        if decision not in _DECISION_SET or risk_tier not in _RISK_TIER_SET:
            return
        with self._lock:
            self._decisions[(decision, risk_tier)] += 1

    def record_session_created(self) -> None:
        with self._lock:
            self._sessions_created += 1

    def record_taint(self) -> None:
        with self._lock:
            self._taints_recorded += 1

    def record_grant_issued(self) -> None:
        with self._lock:
            self._grants_issued += 1

    def record_rejection(self, reason: str) -> None:
        if reason not in _REJECTION_SET:
            return
        with self._lock:
            self._rejections[reason] += 1

    def observe_queue_wait_ms(self, ms: float) -> None:
        with self._lock:
            self._queue_wait_ms.observe(ms)

    def observe_authorize_ms(self, ms: float) -> None:
        with self._lock:
            self._authorize_duration_ms.observe(ms)

    def observe_ledger_append_ms(self, ms: float) -> None:
        with self._lock:
            self._ledger_append_ms.observe(ms)

    def snapshot(
        self,
        *,
        agent_in_flight: int,
        max_agent_in_flight: int,
        approver_in_flight: int,
        max_approver_in_flight: int,
        active_sessions: int | None,
        max_sessions: int,
        ledger_segment_index: int,
        ledger_rotations: int,
        ledger_rotation_deferrals: int = 0,
        durable_audit: bool = False,
        audit_signed: bool = False,
        audit_checkpointed: bool = False,
    ) -> TelemetrySnapshot:
        with self._lock:
            uptime = max(0.0, time.monotonic() - self._started_monotonic)
            decisions = tuple(
                (decision, tier, self._decisions[(decision, tier)])
                for decision in DECISION_LABELS
                for tier in RISK_TIER_LABELS
            )
            rejections = tuple((reason, self._rejections[reason]) for reason in REJECTION_REASONS)
            return TelemetrySnapshot(
                uptime_seconds=uptime,
                agent_in_flight=agent_in_flight,
                max_agent_in_flight=max_agent_in_flight,
                approver_in_flight=approver_in_flight,
                max_approver_in_flight=max_approver_in_flight,
                active_sessions=active_sessions,
                max_sessions=max_sessions,
                ledger_segment_index=ledger_segment_index,
                ledger_rotations=ledger_rotations,
                decisions=decisions,
                sessions_created=self._sessions_created,
                taints_recorded=self._taints_recorded,
                grants_issued=self._grants_issued,
                rejections=rejections,
                queue_wait_ms=self._queue_wait_ms.snapshot(),
                authorize_duration_ms=self._authorize_duration_ms.snapshot(),
                ledger_append_ms=self._ledger_append_ms.snapshot(),
                ledger_rotation_deferrals=ledger_rotation_deferrals,
                durable_audit=durable_audit,
                audit_signed=audit_signed,
                audit_checkpointed=audit_checkpointed,
            )


def _histogram_to_json(hist: HistogramSnapshot) -> dict[str, object]:
    return {
        "count": hist.count,
        "sum_ms": round(hist.sum_ms, 6),
        "buckets": {bound: count for bound, count in hist.buckets},
    }


def snapshot_to_json(snapshot: TelemetrySnapshot) -> dict[str, object]:
    """Render a closed-enum `TelemetrySnapshot` as a deterministic JSON-serializable dictionary."""
    decision_tree: dict[str, dict[str, int]] = {decision: {} for decision in DECISION_LABELS}
    for decision, tier, count in snapshot.decisions:
        decision_tree[decision][tier] = count

    return {
        "schema_version": 1,
        "uptime_seconds": round(snapshot.uptime_seconds, 6),
        "gauges": {
            "agent_in_flight": snapshot.agent_in_flight,
            "max_agent_in_flight": snapshot.max_agent_in_flight,
            "approver_in_flight": snapshot.approver_in_flight,
            "max_approver_in_flight": snapshot.max_approver_in_flight,
            "active_sessions": snapshot.active_sessions,
            "max_sessions": snapshot.max_sessions,
            "ledger_segment_index": snapshot.ledger_segment_index,
            "durable_audit": snapshot.durable_audit,
            "audit_signed": snapshot.audit_signed,
            "audit_checkpointed": snapshot.audit_checkpointed,
        },
        "counters": {
            "decisions": decision_tree,
            "sessions_created": snapshot.sessions_created,
            "taints_recorded": snapshot.taints_recorded,
            "grants_issued": snapshot.grants_issued,
            "ledger_rotations": snapshot.ledger_rotations,
            "ledger_rotation_deferrals": snapshot.ledger_rotation_deferrals,
            "rejections": {reason: count for reason, count in snapshot.rejections},
        },
        "histograms_ms": {
            "queue_wait": _histogram_to_json(snapshot.queue_wait_ms),
            "authorize_duration": _histogram_to_json(snapshot.authorize_duration_ms),
            "ledger_append": _histogram_to_json(snapshot.ledger_append_ms),
        },
    }


def _append_prometheus_histogram(lines: list[str], metric: str, help_text: str, hist: HistogramSnapshot) -> None:
    lines.append(f"# HELP {metric} {help_text}")
    lines.append(f"# TYPE {metric} histogram")
    for bound, count in hist.buckets:
        lines.append(f'{metric}_bucket{{le="{bound}"}} {count}')
    lines.append(f"{metric}_sum {hist.sum_ms:.6f}")
    lines.append(f"{metric}_count {hist.count}")


def render_prometheus(snapshot: TelemetrySnapshot) -> str:
    """Render a `TelemetrySnapshot` in Prometheus 0.0.4 text exposition format."""
    lines: list[str] = [
        "# HELP mellyn_uptime_seconds Authorizer process uptime in seconds.",
        "# TYPE mellyn_uptime_seconds gauge",
        f"mellyn_uptime_seconds {snapshot.uptime_seconds:.6f}",
        "# HELP mellyn_in_flight Current admitted and executing requests by role.",
        "# TYPE mellyn_in_flight gauge",
        f'mellyn_in_flight{{role="agent"}} {snapshot.agent_in_flight}',
        f'mellyn_in_flight{{role="approver"}} {snapshot.approver_in_flight}',
        "# HELP mellyn_max_in_flight Configured in-flight request cap by role.",
        "# TYPE mellyn_max_in_flight gauge",
        f'mellyn_max_in_flight{{role="agent"}} {snapshot.max_agent_in_flight}',
        f'mellyn_max_in_flight{{role="approver"}} {snapshot.max_approver_in_flight}',
    ]
    if snapshot.active_sessions is not None:
        lines.extend(
            [
                "# HELP mellyn_active_sessions Cached count of active unexpired authorizer sessions.",
                "# TYPE mellyn_active_sessions gauge",
                f"mellyn_active_sessions {snapshot.active_sessions}",
            ]
        )
    lines.extend(
        [
            "# HELP mellyn_max_sessions Configured maximum active authorizer sessions.",
            "# TYPE mellyn_max_sessions gauge",
            f"mellyn_max_sessions {snapshot.max_sessions}",
            "# HELP mellyn_ledger_segment_index Current 1-based active audit ledger segment index (0 if in-memory).",
            "# TYPE mellyn_ledger_segment_index gauge",
            f"mellyn_ledger_segment_index {snapshot.ledger_segment_index}",
            "# HELP mellyn_ledger_rotations_total Audit ledger segment rotations completed in this process.",
            "# TYPE mellyn_ledger_rotations_total counter",
            f"mellyn_ledger_rotations_total {snapshot.ledger_rotations}",
            "# HELP mellyn_ledger_rotation_deferrals_total Segment rotations postponed because the active ledger was "
            "in use (Windows).",
            "# TYPE mellyn_ledger_rotation_deferrals_total counter",
            f"mellyn_ledger_rotation_deferrals_total {snapshot.ledger_rotation_deferrals}",
            "# HELP mellyn_audit_durable Whether the authorizer writes audit records to a durable file ledger (1/0).",
            "# TYPE mellyn_audit_durable gauge",
            f"mellyn_audit_durable {1 if snapshot.durable_audit else 0}",
            "# HELP mellyn_audit_signed Whether the authorizer audit ledger signs entries with HMAC-SHA256 (1/0).",
            "# TYPE mellyn_audit_signed gauge",
            f"mellyn_audit_signed {1 if snapshot.audit_signed else 0}",
            "# HELP mellyn_audit_checkpointed Whether the authorizer writes monotonic out-of-ledger checkpoints (1/0).",
            "# TYPE mellyn_audit_checkpointed gauge",
            f"mellyn_audit_checkpointed {1 if snapshot.audit_checkpointed else 0}",
            "# HELP mellyn_authorize_decisions_total Tool call authorization decisions by verdict and risk tier.",
            "# TYPE mellyn_authorize_decisions_total counter",
        ]
    )
    for decision, tier, count in snapshot.decisions:
        lines.append(f'mellyn_authorize_decisions_total{{decision="{decision}",risk_tier="{tier}"}} {count}')

    lines.extend(
        [
            "# HELP mellyn_sessions_created_total Authorizer sessions created in this process.",
            "# TYPE mellyn_sessions_created_total counter",
            f"mellyn_sessions_created_total {snapshot.sessions_created}",
            "# HELP mellyn_taints_recorded_total Explicit taint markers recorded on sessions.",
            "# TYPE mellyn_taints_recorded_total counter",
            f"mellyn_taints_recorded_total {snapshot.taints_recorded}",
            "# HELP mellyn_grants_issued_total Single-use approval grants issued by approvers.",
            "# TYPE mellyn_grants_issued_total counter",
            f"mellyn_grants_issued_total {snapshot.grants_issued}",
            "# HELP mellyn_rejections_total Fail-closed HTTP/queue/session/auth rejections by closed reason.",
            "# TYPE mellyn_rejections_total counter",
        ]
    )
    for reason, count in snapshot.rejections:
        lines.append(f'mellyn_rejections_total{{reason="{reason}"}} {count}')

    _append_prometheus_histogram(
        lines,
        "mellyn_queue_wait_ms",
        "Time spent waiting in the serialized authorizer worker queue in milliseconds.",
        snapshot.queue_wait_ms,
    )
    _append_prometheus_histogram(
        lines,
        "mellyn_authorize_duration_ms",
        "Authorizer.authorize() execution duration on the worker thread in milliseconds.",
        snapshot.authorize_duration_ms,
    )
    _append_prometheus_histogram(
        lines,
        "mellyn_ledger_append_ms",
        "CoreAuditLedger.append() persistence and fsync duration in milliseconds.",
        snapshot.ledger_append_ms,
    )
    return "\n".join(lines) + "\n"
