"""
Tamper-evident append-only JSONL flight recorder (`schema_version = 2`) and universal ledger verifier.

Invariants enforced (per AGENTS.md):
  - Redact Before Disk: compute `artifact_sha256` from the unredacted artifact first,
    redact all secret patterns and planted canary tokens in events, assert no canary survives
    on serialized bytes/JSON, then hash-chain and flush + fsync.
  - Unified v2 Envelope: `{schema_version: 2, seq, prev_hash, entry_hash, source, event}`, with
    canonical hashing over `{schema_version, seq, prev_hash, source, event}` and U+0085/U+2028/U+2029
    escaped on disk (`\\u0085`, `\\u2028`, `\\u2029`).
  - Read-Only Legacy Support & Fail-Closed Migration: `verify_ledger*` (re-exported from `audit_verify`)
    verifies v2, v1 Airlock, and v1 gateway ledgers auto-detected (rejecting mixed or unchained logs). On
    open, writers move entirely-v1 ledgers aside to `<name>.v1-<UTC>` and unchained pre-1.1 logs aside to
    `<name>.pre-chain-<UTC>`, writing a v2 `ledger_rotated` genesis record. Mixed, symlinked, or
    tampered ledgers refuse startup fail closed.
  - Bare-Stdlib Compatibility & Strict DAG: top-level imports use only the Python standard library,
    `mellyn.core.normalize`, `mellyn.core.scan_*`, `mellyn.core.audit_storage`, and `mellyn.core.audit_verify`.
    `pydantic` and `mellyn.core.schemas` are imported lazily inside the Pydantic facades.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import threading
import time
import warnings
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from mellyn.core.audit_signing import (
    CheckpointStore,
    LedgerCheckpoint,
    LedgerKeyMigration,
    LedgerSigningKey,
    build_checkpoint,
    sign_entry,
    verify_checkpoint_signature,
)
from mellyn.core.audit_storage import (
    _LINE_BREAK_ESCAPES as _LINE_BREAK_ESCAPES,
)
from mellyn.core.audit_storage import (
    _WIN_LOCK_TIMEOUT_SECONDS as _WIN_LOCK_TIMEOUT_SECONDS,
)
from mellyn.core.audit_storage import (
    EMPTY_JSON_OBJECT_SHA256 as EMPTY_JSON_OBJECT_SHA256,
)
from mellyn.core.audit_storage import (
    GENESIS_PREV_HASH as GENESIS_PREV_HASH,
)
from mellyn.core.audit_storage import (
    LEDGER_SCHEMA_VERSION as LEDGER_SCHEMA_VERSION,
)
from mellyn.core.audit_storage import (
    LEDGER_SOURCES as LEDGER_SOURCES,
)
from mellyn.core.audit_storage import (
    SEGMENT_SUFFIX_PREFIX as SEGMENT_SUFFIX_PREFIX,
)
from mellyn.core.audit_storage import (
    CoreLedgerEntry as CoreLedgerEntry,
)
from mellyn.core.audit_storage import (
    LedgerAnchor as LedgerAnchor,
)
from mellyn.core.audit_storage import (
    LedgerIntegrityError as LedgerIntegrityError,
)
from mellyn.core.audit_storage import (
    LedgerRotationBusyError as LedgerRotationBusyError,
)
from mellyn.core.audit_storage import (
    LedgerWriterLockError as LedgerWriterLockError,
)
from mellyn.core.audit_storage import (
    RotationMarker as RotationMarker,
)
from mellyn.core.audit_storage import (
    _exclusive_lock as _exclusive_lock,
)
from mellyn.core.audit_storage import (
    _file_identity as _file_identity,
)
from mellyn.core.audit_storage import (
    _fsync_parent_dir as _fsync_parent_dir,
)
from mellyn.core.audit_storage import (
    _HeldFile as _HeldFile,
)
from mellyn.core.audit_storage import (
    _locked_fd as _locked_fd,
)
from mellyn.core.audit_storage import (
    _move_to_segment as _move_to_segment,
)
from mellyn.core.audit_storage import (
    _open_private_fd as _open_private_fd,
)
from mellyn.core.audit_storage import (
    _reject_symlink_path as _reject_symlink_path,
)
from mellyn.core.audit_storage import (
    _rotate_aside as _rotate_aside,
)
from mellyn.core.audit_storage import (
    _WriterLease as _WriterLease,
)
from mellyn.core.audit_storage import (
    discover_ledger_segments as discover_ledger_segments,
)
from mellyn.core.audit_storage import (
    encode_ledger_line as encode_ledger_line,
)
from mellyn.core.audit_storage import (
    is_link_or_junction as is_link_or_junction,
)
from mellyn.core.audit_storage import (
    read_regular_file_nofollow as read_regular_file_nofollow,
)
from mellyn.core.audit_storage import (
    read_rotation_marker as read_rotation_marker,
)
from mellyn.core.audit_storage import (
    remove_rotation_marker as remove_rotation_marker,
)
from mellyn.core.audit_storage import (
    rotation_marker_path_for as rotation_marker_path_for,
)
from mellyn.core.audit_storage import (
    segment_path_for as segment_path_for,
)
from mellyn.core.audit_storage import (
    split_audit_lines as split_audit_lines,
)
from mellyn.core.audit_storage import (
    write_rotation_marker as write_rotation_marker,
)
from mellyn.core.audit_verify import (
    _SHA256_HEX_RE as _SHA256_HEX_RE,
)
from mellyn.core.audit_verify import (
    CoreLedgerVerification as CoreLedgerVerification,
)
from mellyn.core.audit_verify import (
    is_legacy_unchained_bytes as is_legacy_unchained_bytes,
)
from mellyn.core.audit_verify import (
    read_and_verify_ledger_chain_core as read_and_verify_ledger_chain_core,
)
from mellyn.core.audit_verify import (
    verify_archived_segments_core as verify_archived_segments_core,
)
from mellyn.core.audit_verify import (
    verify_ledger as verify_ledger,
)
from mellyn.core.audit_verify import (
    verify_ledger_bytes as verify_ledger_bytes,
)
from mellyn.core.audit_verify import (
    verify_ledger_bytes_core as verify_ledger_bytes_core,
)
from mellyn.core.audit_verify import (
    verify_ledger_chain_core as verify_ledger_chain_core,
)
from mellyn.core.audit_verify import (
    verify_ledger_file_core as verify_ledger_file_core,
)
from mellyn.core.audit_verify import (
    verify_ledger_lines_core as verify_ledger_lines_core,
)
from mellyn.core.normalize import (
    JsonObject,
    JsonValue,
    as_json_object,
    canonical_json_bytes,
    normalize_str,
    sha256_canonical,
    sha256_exact,
)
from mellyn.core.scan_canary import (
    _iter_json_strings as _iter_json_strings,
)
from mellyn.core.scan_canary import (
    _split_fragments_cover_canary as _split_fragments_cover_canary,
)
from mellyn.core.scan_canary import (
    any_canary_present,
    any_canary_present_in_json,
)
from mellyn.core.scan_canary import (
    canary_present as canary_present,
)
from mellyn.core.scan_canary import (
    canary_present_in_json as canary_present_in_json,
)
from mellyn.core.scan_canary import (
    extract_split_canary_views as extract_split_canary_views,
)
from mellyn.core.scan_canary import (
    redact_canary_in_text as redact_canary_in_text,
)
from mellyn.core.scan_canary import (
    split_fragment_length as split_fragment_length,
)
from mellyn.core.scan_secrets import (
    redact_core_secrets as redact_core_secrets,
)
from mellyn.core.scan_secrets import (
    redact_encoded_secret_tokens as redact_encoded_secret_tokens,
)
from mellyn.core.scan_text import (
    SPLIT_COVERAGE_MIN_CANARY_CHARS as SPLIT_COVERAGE_MIN_CANARY_CHARS,
)
from mellyn.core.scan_text import (
    unescape_text as unescape_text,
)

if TYPE_CHECKING:
    from mellyn.core.schemas import AuditLedgerEntry, ZoneEvent


def _redact_dict(
    value: JsonObject,
    *,
    canary_tokens: tuple[str, ...],
    extra_redactor: Callable[[str], str] | None,
) -> JsonObject:
    redacted_dict: dict[str, JsonValue] = {}
    for k, v in value.items():
        safe_k = redact_core_secrets(k, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
        safe_v = _redact_json_value(v, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
        redacted_dict[safe_k] = safe_v
    return redacted_dict


def _redact_json_value(
    value: JsonValue,
    *,
    canary_tokens: tuple[str, ...],
    extra_redactor: Callable[[str], str] | None,
) -> JsonValue:
    if isinstance(value, str):
        return redact_core_secrets(value, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    if isinstance(value, list):
        return [_redact_json_value(item, canary_tokens=canary_tokens, extra_redactor=extra_redactor) for item in value]
    if isinstance(value, dict):
        return _redact_dict(value, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    return value


def _split_canary_in(value: JsonValue, canary_tokens: tuple[str, ...]) -> bool:
    return any_canary_present_in_json(value, canary_tokens)


def _carries_canary_piece(value: JsonValue, canary_tokens: tuple[str, ...]) -> bool:
    """True when some string in `value` holds a canary fragment the split check counts, or a split of its own."""
    if isinstance(value, list | dict) and _split_canary_in(value, canary_tokens):
        return True
    for canary in canary_tokens:
        norm = normalize_str(canary)
        if len(norm) < 8:
            continue
        folded = norm.casefold()
        k = min(split_fragment_length(norm), len(folded))
        windows = {folded[i : i + k] for i in range(len(folded) - k + 1)}
        if any(any(w in normalize_str(s).casefold() for w in windows) for s in _iter_json_strings(value)):
            return True
    return False


_SAFE_GATEWAY_STRUCTURAL_FIELDS = frozenset(
    {
        "audit_id",
        "timestamp",
        "decision",
        "risk_tier",
        "tainted",
        "args_sha256",
        "policy_id",
        "grant_id",
        "event_type",
        "taint_count",
        "enforcement_mode",
    }
)


def _sanitize_json_event(
    event: JsonObject,
    *,
    canary_tokens: tuple[str, ...],
    extra_redactor: Callable[[str], str] | None,
) -> JsonObject:
    safe_event = _redact_dict(event, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    if not canary_tokens or not _split_canary_in(safe_event, canary_tokens):
        return safe_event

    scrubbed: dict[str, JsonValue] = {}
    for k, v in safe_event.items():
        if k in _SAFE_GATEWAY_STRUCTURAL_FIELDS:
            scrubbed[k] = v
        elif isinstance(v, list):
            scrubbed[k] = ["[REDACTED_CANARY]" if _carries_canary_piece(item, canary_tokens) else item for item in v]
        elif _carries_canary_piece(v, canary_tokens):
            scrubbed[k] = "[REDACTED_CANARY]" if not isinstance(v, dict) else {"redacted": "[REDACTED_CANARY]"}
        else:
            scrubbed[k] = v

    if _split_canary_in(scrubbed, canary_tokens):
        for field in ("reasons", "taint_sources"):
            if isinstance(scrubbed.get(field), list):
                scrubbed[field] = ["[REDACTED_CANARY]"]
        for field in ("tool_name", "mcp_server", "action", "reason", "request_id"):
            if scrubbed.get(field) is not None:
                scrubbed[field] = "[REDACTED_CANARY]"
        sid = scrubbed.get("session_id")
        if isinstance(sid, str) and any_canary_present(sid, canary_tokens):
            scrubbed["session_id"] = "[REDACTED_CANARY]"
        if isinstance(scrubbed.get("metadata"), dict):
            scrubbed["metadata"] = {"redacted": "[REDACTED_CANARY]"}
        if _split_canary_in(scrubbed, canary_tokens):
            for k in list(scrubbed):
                if k in _SAFE_GATEWAY_STRUCTURAL_FIELDS:
                    continue
                val = scrubbed[k]
                if isinstance(val, str):
                    scrubbed[k] = "[REDACTED_CANARY]"
                elif isinstance(val, list):
                    scrubbed[k] = ["[REDACTED_CANARY]"]
                elif isinstance(val, dict):
                    scrubbed[k] = {"redacted": "[REDACTED_CANARY]"}
    return scrubbed


def _sanitize_event(
    event: ZoneEvent,
    *,
    artifact_sha256: str,
    canary_tokens: tuple[str, ...],
    extra_redactor: Callable[[str], str] | None,
) -> ZoneEvent:
    from mellyn.core.schemas import RedactionRecord, ZoneEvent

    safe_meta = _redact_dict(event.metadata, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    safe_req_id: int | str | None = (
        redact_core_secrets(event.request_id, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
        if isinstance(event.request_id, str)
        else event.request_id
    )
    safe_tool = (
        redact_core_secrets(event.tool_name, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
        if event.tool_name is not None
        else None
    )
    safe_action = redact_core_secrets(event.action, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    safe_reason = redact_core_secrets(event.reason, canary_tokens=canary_tokens, extra_redactor=extra_redactor)
    safe_redactions = [
        RedactionRecord(
            kind=rec.kind,
            rule_id=rec.rule_id,
            field_path=redact_core_secrets(rec.field_path, canary_tokens=canary_tokens, extra_redactor=extra_redactor),
            match_sha256=rec.match_sha256,
        )
        for rec in event.redactions
    ]

    def _peer_view() -> JsonObject:
        view: JsonObject = {"action": safe_action, "reason": safe_reason, "metadata": safe_meta}
        if safe_tool is not None:
            view["tool_name"] = safe_tool
        if isinstance(safe_req_id, str):
            view["request_id"] = safe_req_id
        if safe_redactions:
            view["redactions"] = [rec.field_path for rec in safe_redactions]
        return view

    if canary_tokens and _split_canary_in(_peer_view(), canary_tokens):

        def _scrub(text: str) -> str:
            return "[REDACTED_CANARY]" if _carries_canary_piece(text, canary_tokens) else text

        safe_meta = {
            k: ("[REDACTED_CANARY]" if _carries_canary_piece(v, canary_tokens) else v) for k, v in safe_meta.items()
        }
        safe_action, safe_reason = _scrub(safe_action), _scrub(safe_reason)
        safe_tool = _scrub(safe_tool) if safe_tool is not None else None
        safe_req_id = _scrub(safe_req_id) if isinstance(safe_req_id, str) else safe_req_id
        safe_redactions = [
            RedactionRecord(
                kind=rec.kind,
                rule_id=rec.rule_id,
                field_path="$[redacted]" if _carries_canary_piece(rec.field_path, canary_tokens) else rec.field_path,
                match_sha256=rec.match_sha256,
            )
            for rec in safe_redactions
        ]
        if _split_canary_in(_peer_view(), canary_tokens):
            safe_action = safe_reason = "[REDACTED_CANARY]"
            safe_tool = "[REDACTED_CANARY]" if safe_tool is not None else None
            safe_req_id = "[REDACTED_CANARY]" if isinstance(safe_req_id, str) else safe_req_id
            safe_redactions = [
                RedactionRecord(
                    kind=rec.kind,
                    rule_id=rec.rule_id,
                    field_path="$[redacted]",
                    match_sha256=rec.match_sha256,
                )
                for rec in safe_redactions
            ]
            sid = safe_meta.get("session_id")
            keep_sid = isinstance(sid, str) and not any_canary_present(sid, canary_tokens)
            safe_meta = (
                {"session_id": sid, "redacted": "[REDACTED_CANARY]"} if keep_sid else {"redacted": "[REDACTED_CANARY]"}
            )

    return ZoneEvent(
        event_id=redact_core_secrets(event.event_id, canary_tokens=canary_tokens, extra_redactor=extra_redactor),
        timestamp_utc=event.timestamp_utc,
        zone=event.zone,
        action=safe_action,
        verdict_allow=event.verdict_allow,
        severity=event.severity,
        rule_id=redact_core_secrets(event.rule_id, canary_tokens=canary_tokens, extra_redactor=extra_redactor),
        reason=safe_reason,
        artifact_sha256=artifact_sha256,
        tool_name=safe_tool,
        request_id=safe_req_id,
        redactions=safe_redactions,
        metadata=safe_meta,
    )


def _default_rotation_event(rotated_path: Path, rotated_format: str, rotated_sha256: str) -> JsonObject:
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "event_id": f"evt_rot_{secrets.token_hex(8)}",
        "timestamp_utc": ts,
        "zone": "core",
        "action": "audit/ledger_rotated",
        "verdict_allow": True,
        "severity": "INFO",
        "rule_id": "core.ledger_rotated",
        "reason": f"Moved {rotated_format} audit ledger to '{rotated_path.name}' and started schema_version=2 chain.",
        "artifact_sha256": rotated_sha256,
        "tool_name": "audit/ledger",
        "request_id": None,
        "redactions": [],
        "metadata": {
            "event_type": "ledger_rotated",
            "rotated_from": rotated_path.name,
            "rotated_format": rotated_format,
            "rotated_sha256": rotated_sha256,
        },
    }


def _default_segment_rotation_event(
    prev_segment: Path,
    prev_index: int,
    segment_index: int,
    prev_last_seq: int,
    prev_last_hash: str,
    prev_sha256: str,
) -> JsonObject:
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "event_id": f"evt_seg_{secrets.token_hex(8)}",
        "timestamp_utc": ts,
        "zone": "core",
        "action": "audit/ledger_segment_rotated",
        "verdict_allow": True,
        "severity": "INFO",
        "rule_id": "core.ledger_segment_rotated",
        "reason": (
            f"Rotated audit ledger segment {prev_index} ('{prev_segment.name}') to segment {segment_index} "
            f"continuing from seq {prev_last_seq}."
        ),
        "artifact_sha256": prev_sha256,
        "tool_name": "audit/ledger",
        "request_id": None,
        "redactions": [],
        "metadata": {
            "event_type": "ledger_segment_rotated",
            "segment_index": segment_index,
            "prev_segment": prev_segment.name,
            "prev_segment_index": prev_index,
            "prev_segment_last_seq": prev_last_seq,
            "prev_segment_last_hash": prev_last_hash,
            "prev_segment_sha256": prev_sha256,
        },
    }


def _default_seal_event(
    sealed_entry_count: int,
    sealed_last_seq: int,
    sealed_last_hash: str,
    segment_index: int,
    reason: str,
) -> JsonObject:
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "event_id": f"evt_seal_{secrets.token_hex(8)}",
        "timestamp_utc": ts,
        "zone": "core",
        "action": "audit/ledger_sealed",
        "verdict_allow": True,
        "severity": "INFO",
        "rule_id": "core.ledger_sealed",
        "reason": reason,
        "artifact_sha256": sealed_last_hash,
        "tool_name": "audit/ledger",
        "request_id": None,
        "redactions": [],
        "metadata": {
            "event_type": "ledger_sealed",
            "sealed_entry_count": sealed_entry_count,
            "sealed_last_seq": sealed_last_seq,
            "sealed_last_hash": sealed_last_hash,
            "segment_index": segment_index,
        },
    }


def _default_recovery_event(
    recovered_from_seq: int,
    recovered_from_hash: str,
    segment_index: int,
) -> JsonObject:
    ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "event_id": f"evt_rec_{secrets.token_hex(8)}",
        "timestamp_utc": ts,
        "zone": "core",
        "action": "audit/ledger_recovery",
        "verdict_allow": True,
        "severity": "WARN",
        "rule_id": "core.ledger_recovery",
        "reason": (
            f"Reopened unsealed audit ledger from seq {recovered_from_seq} "
            "(prior process exited without a shutdown seal)."
        ),
        "artifact_sha256": recovered_from_hash,
        "tool_name": "audit/ledger",
        "request_id": None,
        "redactions": [],
        "metadata": {
            "event_type": "ledger_recovery",
            "recovered_from_seq": recovered_from_seq,
            "recovered_from_hash": recovered_from_hash,
            "segment_index": segment_index,
            "prior_end_unsealed": True,
        },
    }


_ROTATION_RETRY_BACKOFF_SECONDS = 1.0


def _key_change_hint(signer: LedgerSigningKey | None, *, segmented: bool = False) -> str:
    """Point an operator who just enabled or rotated the HMAC key at the one-restart migration."""
    if signer is None:
        return ""
    if segmented:
        return (
            " If the HMAC key was just enabled or rotated, verify the ledger with `mellyn verify` under the old key, "
            "then move it, its segments and the checkpoint aside (key migration does not cover segmented ledgers)."
        )
    return (
        " If the HMAC key was just enabled or rotated, set MELLYN_AUDIT_ADOPT_UNSIGNED_LEDGER=1 or "
        "MELLYN_AUDIT_HMAC_PREVIOUS_KEY_FILE for one restart to verify and archive the old ledger."
    )


def _read_all_fd(fd: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


class CoreAuditLedger:
    """
    Unified `schema_version = 2` append-only redacted hash-chained JSONL writer.

    Supports file-backed ledgers (with symlink refusal, `0o600` file creation, cross-process OS lock,
    optional fail-closed single-writer lease, `fsync`, chained segment rotation, v1/pre-chain move-aside
    rotation, and external anchor checks) as well as in-memory / `TextIO` sinks for isolated tests.
    """

    def __init__(
        self,
        path: Path | None = None,
        *,
        sink: TextIO | None = None,
        source: str = "airlock",
        canary_tokens: Sequence[str] = (),
        redactor: Callable[[str], str] | None = None,
        anchor: LedgerAnchor | None = None,
        create_empty: bool = False,
        start_seq: int = 0,
        prev_hash: str = GENESIS_PREV_HASH,
        now_fn: Callable[[], datetime] | None = None,
        rotation_event_factory: Callable[[Path, str, str], JsonObject] | None = None,
        keep_open: bool = False,
        exclusive_writer: bool = False,
        max_segment_bytes: int | None = None,
        max_segment_entries: int | None = None,
        segment_rotation_event_factory: Callable[[Path, int, int, int, str, str], JsonObject] | None = None,
        signer: LedgerSigningKey | None = None,
        checkpoint_store: CheckpointStore | None = None,
        seal_on_close: bool = False,
        record_recovery: bool = False,
        seal_event_factory: Callable[[int, int, str, int, str], JsonObject] | None = None,
        recovery_event_factory: Callable[[int, str, int], JsonObject] | None = None,
        key_migration: LedgerKeyMigration | None = None,
    ) -> None:
        """
        `key_migration` (operator opt-in, one restart) archives an existing ledger written unsigned or under a
        previous HMAC key, once it fully verifies under that old configuration, and starts a new signed ledger.

        `keep_open=True` holds the ledger and lock file descriptors open between appends (see `_HeldFile`); the
        owner must call `close()`. `exclusive_writer=True` acquires a non-blocking `.writer.lock` lease and fails
        closed if another active writer already holds the ledger.
        """
        if source not in LEDGER_SOURCES:
            raise ValueError(f"Unsupported ledger source: {source!r}")
        if path is not None and sink is not None:
            raise ValueError("Cannot specify both a file path and a TextIO sink.")
        if max_segment_bytes is not None and (isinstance(max_segment_bytes, bool) or max_segment_bytes < 1):
            raise ValueError("max_segment_bytes must be a positive integer.")
        if max_segment_entries is not None and (isinstance(max_segment_entries, bool) or max_segment_entries < 1):
            raise ValueError("max_segment_entries must be a positive integer.")
        if path is None and (exclusive_writer or max_segment_bytes is not None or max_segment_entries is not None):
            raise ValueError("exclusive_writer and segment rotation require a file-backed ledger path.")
        if key_migration is not None and signer is None:
            raise ValueError("An audit ledger key migration needs the new HMAC signing key to be configured.")

        self.path = path
        self._sink = sink
        self.source = source
        self.canary_tokens = tuple(t for t in canary_tokens if t)
        self._extra_redactor = redactor
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._thread_lock = threading.Lock()
        self._next_seq = start_seq
        self._prev_hash = prev_hash
        self._known_size = 0
        self._known_tail = b""
        self._closed = False
        self.rotated_legacy_path: Path | None = None
        self.rotated_legacy_format: str | None = None
        self.rotation_entry: CoreLedgerEntry | None = None
        self.segment_rotation_entry: CoreLedgerEntry | None = None
        self.recovery_entry: CoreLedgerEntry | None = None
        self._last_rotation_entry: CoreLedgerEntry | None = None
        self._held_ledger: _HeldFile | None = None
        self._held_lock: _HeldFile | None = None
        self._writer_lease: _WriterLease | None = None
        self._max_segment_bytes = max_segment_bytes
        self._max_segment_entries = max_segment_entries
        self._segment_rotation_event_factory = segment_rotation_event_factory
        self._segment_index = 1
        self._segment_entry_count = 0
        self._rotation_count = 0
        self._rotation_deferrals = 0
        self._rotation_retry_at = 0.0
        self._rotation_incomplete = False
        self._on_append_ms: Callable[[float], None] | None = None
        self._rotated_segments: list[Path] = []
        self._signer = signer
        self._checkpoint_store = checkpoint_store
        self._seal_on_close = seal_on_close
        self._record_recovery = record_recovery
        self._seal_event_factory = seal_event_factory
        self._recovery_event_factory = recovery_event_factory
        self._sealed = False
        self._checkpoint_error: str | None = None
        self._checkpoint_conflict: str | None = None

        if self.path is None:
            self._lock_path: Path | None = None
            return

        _reject_symlink_path(self.path)
        if self.path.exists() and self.path.is_dir():
            raise LedgerIntegrityError(f"Audit ledger path '{self.path}' is a directory.")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        _reject_symlink_path(self.path)
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        _reject_symlink_path(self._lock_path)

        try:
            if exclusive_writer:
                self._writer_lease = _WriterLease.acquire(self.path)

            with _exclusive_lock(self._lock_path):
                stored_cp: LedgerCheckpoint | None = None
                if self._checkpoint_store is not None:
                    stored_cp = self._checkpoint_store.load()
                    if stored_cp is not None:
                        cp_err = verify_checkpoint_signature(stored_cp, self._signer)
                        # During a key migration the checkpoint may still be the old configuration's; it is then
                        # checked against the old ledger below rather than accepted here.
                        if cp_err is not None and (
                            key_migration is None
                            or verify_checkpoint_signature(stored_cp, key_migration.previous_verifier) is not None
                        ):
                            raise LedgerIntegrityError(cp_err + _key_change_hint(self._signer))

                archived = discover_ledger_segments(self.path)
                hardlink_leftover = self._drop_hardlinked_active_locked(archived)
                marker = read_rotation_marker(self.path)
                raw = read_regular_file_nofollow(self.path) if self.path.exists() else b""
                need_recovery = False
                if archived and raw:
                    check = verify_ledger_chain_core(
                        self.path,
                        anchor=anchor,
                        settle=False,
                        verifier=self._signer,
                        checkpoint=stored_cp,
                    )
                    if not check.valid or check.last_hash is None:
                        raise LedgerIntegrityError(
                            f"Refusing to append to tampered segmented audit ledger '{self.path}': {check.reason}"
                            + _key_change_hint(self._signer, segmented=True)
                        )
                    self._next_seq = check.entry_count
                    self._prev_hash = check.last_hash
                    self._segment_index = check.segment_count
                    self._segment_entry_count = len(raw[:-1].split(b"\n"))
                    self._known_size = len(raw)
                    self._known_tail = raw[raw.rfind(b"\n", 0, len(raw) - 1) + 1 :]
                    self._rotated_segments = list(archived)
                    self._sealed = check.sealed
                    need_recovery = self._record_recovery and not check.sealed
                elif archived:
                    check, _, last_seg_sha = verify_archived_segments_core(
                        archived,
                        anchor=anchor,
                        verifier=self._signer,
                        checkpoint=stored_cp,
                    )
                    if not check.valid or check.last_seq is None or check.last_hash is None or last_seg_sha is None:
                        raise LedgerIntegrityError(
                            f"Refusing to recover tampered segmented audit ledger '{self.path}': {check.reason}"
                        )
                    # A missing or empty active file is what a crash mid-rotation leaves, but it is also what
                    # deleting or truncating the active ledger (or the newest segment plus the active file)
                    # leaves. Resume only with evidence of the former: the marker written before the move, pinning
                    # exactly this segment, or the active file having been a second link to it.
                    vouched = marker is not None and (
                        marker.segment_name == archived[-1].name
                        and marker.segment_index == len(archived)
                        and marker.segment_sha256 == last_seg_sha
                        and marker.last_seq == check.last_seq
                        and marker.last_hash == check.last_hash
                    )
                    if not (vouched or hardlink_leftover):
                        raise LedgerIntegrityError(
                            f"Refusing to resume audit ledger '{self.path}': the active file is missing or empty "
                            f"while {len(archived)} archived segment(s) exist, and no rotation marker matching "
                            f"'{archived[-1].name}' shows this is an interrupted rotation. Entries may have been "
                            "truncated or deleted; restore the active ledger, or move the ledger and its segments "
                            "aside to start a new one."
                        )
                    self._next_seq = check.entry_count
                    self._prev_hash = check.last_hash
                    self._segment_index = len(archived) + 1
                    self._rotated_segments = list(archived)
                    prev_seg = archived[-1]
                    factory = self._segment_rotation_event_factory or _default_segment_rotation_event
                    self.segment_rotation_entry = self._append_locked(
                        factory(
                            prev_seg,
                            len(archived),
                            self._segment_index,
                            check.last_seq,
                            check.last_hash,
                            last_seg_sha,
                        ),
                        source=self.source,
                        pre_sanitized=False,
                        allow_rotate=False,
                    )
                elif raw:
                    check = verify_ledger_bytes_core(
                        raw,
                        anchor=anchor,
                        verifier=self._signer,
                        checkpoint=stored_cp,
                    )
                    if check.valid and check.ledger_format == "v2":
                        self._next_seq = check.entry_count
                        self._prev_hash = check.last_hash if check.last_hash is not None else GENESIS_PREV_HASH
                        self._segment_entry_count = check.entry_count
                        self._known_size = len(raw)
                        self._known_tail = raw[raw.rfind(b"\n", 0, len(raw) - 1) + 1 :]
                        self._sealed = check.sealed
                        need_recovery = self._record_recovery and not check.sealed
                    else:
                        legacy_check = (
                            verify_ledger_bytes_core(raw, anchor=anchor)
                            if (stored_cp is None and anchor is None)
                            else None
                        )
                        if (
                            legacy_check is not None
                            and legacy_check.valid
                            and legacy_check.ledger_format
                            in (
                                "v1_airlock",
                                "v1_gateway",
                            )
                        ):
                            self._rotate_legacy_locked(
                                raw=raw,
                                tag="v1",
                                rotated_format=legacy_check.ledger_format,
                                rotation_event_factory=rotation_event_factory,
                            )
                        elif stored_cp is None and anchor is None and is_legacy_unchained_bytes(raw):
                            self._rotate_legacy_locked(
                                raw=raw,
                                tag="pre-chain",
                                rotated_format="pre_chain",
                                rotation_event_factory=rotation_event_factory,
                            )
                        elif key_migration is not None and self._migrate_ledger_key_locked(
                            raw=raw,
                            anchor=anchor,
                            stored_cp=stored_cp,
                            migration=key_migration,
                            rotation_event_factory=rotation_event_factory,
                        ):
                            pass
                        else:
                            raise LedgerIntegrityError(
                                f"Refusing to append to tampered audit ledger '{self.path}': {check.reason}"
                                + _key_change_hint(self._signer)
                            )
                else:
                    if anchor is not None:
                        raise LedgerIntegrityError(
                            f"Refusing empty/missing audit ledger '{self.path}': anchor expects seq {anchor[0]}."
                        )
                    if stored_cp is not None:
                        raise LedgerIntegrityError(
                            f"Refusing empty/missing audit ledger '{self.path}': "
                            f"checkpoint expects seq {stored_cp.seq}."
                        )
                    if create_empty:
                        fd = _open_private_fd(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
                        os.close(fd)
                # Any marker is now spent: the rotation either never moved the file, already wrote its
                # continuation record, or was completed above. A stale one must not vouch for a later truncation.
                remove_rotation_marker(self.path)

                if need_recovery and self._next_seq > 0:
                    rec_factory = self._recovery_event_factory or _default_recovery_event
                    self.recovery_entry = self._append_locked(
                        rec_factory(self._next_seq - 1, self._prev_hash, self._segment_index),
                        source=self.source,
                        pre_sanitized=False,
                        allow_rotate=False,
                    )

            if keep_open:
                self._held_ledger = _HeldFile(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
                self._held_lock = _HeldFile(self._lock_path, os.O_RDWR | os.O_CREAT)
        except Exception:
            for held in (self._held_ledger, self._held_lock):
                if held is not None:
                    held.close()
            if self._writer_lease is not None:
                self._writer_lease.release()
            raise

    @property
    def next_seq(self) -> int:
        return self._next_seq

    @property
    def prev_hash(self) -> str:
        return self._prev_hash

    @property
    def head(self) -> LedgerAnchor | None:
        return None if self._next_seq == 0 else (self._next_seq - 1, self._prev_hash)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def segment_index(self) -> int:
        return self._segment_index

    @property
    def rotation_count(self) -> int:
        return self._rotation_count

    @property
    def rotation_deferrals(self) -> int:
        """Segment rotations postponed because the OS refused to move the active file (see `_append_locked`)."""
        return self._rotation_deferrals

    @property
    def rotated_segments(self) -> tuple[Path, ...]:
        return tuple(self._rotated_segments)

    @property
    def is_signed(self) -> bool:
        return self._signer is not None

    @property
    def has_checkpoint(self) -> bool:
        return self._checkpoint_store is not None

    @property
    def is_sealed(self) -> bool:
        return self._sealed

    @property
    def checkpoint_store(self) -> CheckpointStore | None:
        return self._checkpoint_store

    @property
    def checkpoint_error(self) -> str | None:
        """The last checkpoint save failure, cleared by the next successful save."""
        return self._checkpoint_error

    def owned_files(self) -> tuple[tuple[Path, tuple[str, ...]], ...]:
        """Files owned by this ledger (its JSONL/lock/siblings plus any checkpoint file)."""
        files: list[tuple[Path, tuple[str, ...]]] = []
        if self.path is not None:
            files.append((self.path, ("", ".*")))
        if self._checkpoint_store is not None:
            files.extend(self._checkpoint_store.owned_files())
        return tuple(files)

    def set_append_observer(self, callback: Callable[[float], None] | None) -> None:
        """Register an optional stdlib observer called with `append()` duration in milliseconds."""
        self._on_append_ms = callback

    def consume_last_rotation_entry(self) -> CoreLedgerEntry | None:
        """Return and clear the continuation entry produced by the most recent segment rotation, if any."""
        entry = self._last_rotation_entry
        self._last_rotation_entry = None
        return entry

    def _run_with_os_lock[T](self, fn: Callable[[], T]) -> T:
        if self._held_lock is not None:
            with _locked_fd(self._held_lock.get()):
                return fn()
        if self._lock_path is not None:
            with _exclusive_lock(self._lock_path):
                return fn()
        return fn()

    def _refresh_tail_locked(self) -> None:
        """Adopt entries another writer appended since our last write. The caller holds the OS lock."""
        if self.path is None:
            return
        if self._held_ledger is not None:
            if not self._fd_unchanged_since_last_write(self._held_ledger.get()):
                self._adopt_verified_tail(anchor=self.head)
            return
        _reject_symlink_path(self.path)
        fd = _open_private_fd(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
        try:
            if not self._fd_unchanged_since_last_write(fd):
                self._adopt_verified_tail(anchor=self.head)
        finally:
            os.close(fd)

    def _seal_locked(self, *, reason: str) -> CoreLedgerEntry | None:
        if self._next_seq < 1 or self._sealed:
            return None
        # The seal's metadata names the entry it closes, so build it from the on-disk tail: another writer sharing
        # this ledger may have appended (or sealed) since our last write, and a stale seal breaks the chain.
        self._refresh_tail_locked()
        if self._next_seq < 1 or self._sealed:
            return None
        factory = self._seal_event_factory or _default_seal_event
        seal_event = factory(
            self._next_seq,
            self._next_seq - 1,
            self._prev_hash,
            self._segment_index,
            reason,
        )
        return self._append_locked(
            seal_event,
            source=self.source,
            pre_sanitized=False,
            allow_rotate=False,
            is_seal=True,
        )

    def seal(self, *, reason: str = "Clean ledger shutdown.") -> CoreLedgerEntry | None:
        """Append a `ledger_sealed` shutdown record and update any checkpoint store (`sealed=True`)."""
        if self._closed:
            raise LedgerIntegrityError("Audit ledger handle is closed.")
        with self._thread_lock:
            if self._next_seq < 1 or self._sealed:
                return None
            return self._run_with_os_lock(lambda: self._seal_locked(reason=reason))

    def close(self) -> None:
        with self._thread_lock:
            seal_exc: BaseException | None = None
            try:
                if self._seal_on_close and not self._closed and self._next_seq > 0 and not self._sealed:
                    try:
                        self._run_with_os_lock(lambda: self._seal_locked(reason="Clean ledger shutdown."))
                    except BaseException as exc:
                        seal_exc = exc
                if self._sink is not None and not self._closed:
                    close_fn = getattr(self._sink, "close", None)
                    if callable(close_fn):
                        close_fn()
                for held in (self._held_ledger, self._held_lock):
                    if held is not None:
                        held.close()
            finally:
                if self._writer_lease is not None:
                    self._writer_lease.release()
                self._closed = True
            if seal_exc is not None:
                raise seal_exc

    def flush(self) -> None:
        with self._thread_lock:
            if self._sink is not None and not self._closed:
                self._sink.flush()

    def _rotate_legacy_locked(
        self,
        *,
        raw: bytes,
        tag: str,
        rotated_format: str,
        rotation_event_factory: Callable[[Path, str, str], JsonObject] | None,
    ) -> None:
        if self.path is None:
            raise LedgerIntegrityError("Cannot rotate legacy audit ledger without a file path.")
        rotated_sha = hashlib.sha256(raw).hexdigest()
        rotated = _rotate_aside(self.path, tag=tag, now_fn=self._now_fn)
        self.rotated_legacy_path = rotated
        self.rotated_legacy_format = rotated_format
        factory = rotation_event_factory or _default_rotation_event
        self.rotation_entry = self._append_locked(
            factory(rotated, rotated_format, rotated_sha),
            source=self.source,
            pre_sanitized=False,
            allow_rotate=False,
        )

    def _migrate_ledger_key_locked(
        self,
        *,
        raw: bytes,
        anchor: LedgerAnchor | None,
        stored_cp: LedgerCheckpoint | None,
        migration: LedgerKeyMigration,
        rotation_event_factory: Callable[[Path, str, str], JsonObject] | None,
    ) -> bool:
        """
        Archive a ledger written unsigned or under the previous key, and its checkpoint, then start a new signed
        chain whose first entry pins the archived file's SHA-256. Returns False (nothing moved) unless the old ledger
        fully verifies under the old configuration, including any stored checkpoint.
        """
        prev = migration.previous_verifier
        old = verify_ledger_bytes_core(raw, anchor=anchor, verifier=prev, checkpoint=stored_cp)
        if not old.valid or old.ledger_format != "v2":
            return False
        if prev is None and old.signed:
            return False
        if prev is not None and not old.signature_verified:
            return False
        tag, rotated_format = ("unsigned", "v2_unsigned") if prev is None else ("prior-signer", "v2_prior_signer")
        if self._checkpoint_store is not None:
            self._checkpoint_store.archive_aside(tag=tag)
        self._rotate_legacy_locked(
            raw=raw,
            tag=tag,
            rotated_format=rotated_format,
            rotation_event_factory=rotation_event_factory,
        )
        return True

    def _drop_hardlinked_active_locked(self, archived: Sequence[Path]) -> bool:
        """
        Finish a POSIX rotation that crashed between `link(active, segment)` and `unlink(active)`.

        The active name and the newest segment are then two names for one file, so dropping the active name loses
        nothing. Returns True when it did, which is itself proof of an interrupted rotation.
        """
        if self.path is None or not archived or not self.path.exists():
            return False
        try:
            same = os.path.samefile(self.path, archived[-1])
        except OSError:
            return False
        if not same:
            return False
        self.path.unlink()
        _fsync_parent_dir(self.path)
        return True

    def _should_rotate_segment(self, size_before: int) -> bool:
        if self.path is None or size_before <= 0 or self._segment_entry_count <= 0:
            return False
        if self._rotation_retry_at and time.monotonic() < self._rotation_retry_at:
            return False
        if self._max_segment_bytes is not None and size_before >= self._max_segment_bytes:
            return True
        if self._max_segment_entries is not None and self._segment_entry_count >= self._max_segment_entries:
            return True
        return False

    def _rotate_segment_locked(self, current_raw: bytes) -> CoreLedgerEntry:
        if self.path is None or self._next_seq < 1:
            raise LedgerIntegrityError("Cannot rotate an uninitialized or memory-backed audit ledger.")
        prev_index = self._segment_index
        prev_last_seq = self._next_seq - 1
        prev_last_hash = self._prev_hash
        prev_sha256 = hashlib.sha256(current_raw).hexdigest()
        write_rotation_marker(
            self.path,
            RotationMarker(
                segment_name=segment_path_for(self.path, prev_index).name,
                segment_index=prev_index,
                segment_sha256=prev_sha256,
                last_seq=prev_last_seq,
                last_hash=prev_last_hash,
            ),
        )
        try:
            archived_path = _move_to_segment(self.path, segment_index=prev_index)
        except BaseException:
            # `_move_to_segment` raises only with nothing moved, so the marker vouches for nothing: drop it.
            with contextlib.suppress(OSError):
                remove_rotation_marker(self.path)
            raise
        # Until the continuation record is durable and the marker gone, refuse further appends: a fresh empty active
        # file would otherwise take ordinary entries without the header that pins the archived segment.
        self._rotation_incomplete = True
        self._rotated_segments.append(archived_path)
        self._segment_index = prev_index + 1
        self._rotation_count += 1
        self._segment_entry_count = 0
        self._known_size = 0
        self._known_tail = b""

        factory = self._segment_rotation_event_factory or _default_segment_rotation_event
        cont_entry = self._append_locked(
            factory(
                archived_path,
                prev_index,
                self._segment_index,
                prev_last_seq,
                prev_last_hash,
                prev_sha256,
            ),
            source=self.source,
            pre_sanitized=False,
            allow_rotate=False,
        )
        remove_rotation_marker(self.path)
        self._rotation_incomplete = False
        self.segment_rotation_entry = cont_entry
        self._last_rotation_entry = cont_entry
        return cont_entry

    def _fd_unchanged_since_last_write(self, fd: int) -> bool:
        """True when the file has not changed on disk since our last append (reads via the append handle)."""
        size = os.fstat(fd).st_size
        if size != self._known_size:
            return False
        if not self._known_tail:
            return True
        os.lseek(fd, size - len(self._known_tail), os.SEEK_SET)
        return os.read(fd, len(self._known_tail)) == self._known_tail

    def _adopt_verified_tail(self, *, anchor: LedgerAnchor | None) -> None:
        if self.path is None:
            return
        _reject_symlink_path(self.path)
        stored_cp = self._checkpoint_store.load() if self._checkpoint_store is not None else None
        if stored_cp is not None:
            cp_err = verify_checkpoint_signature(stored_cp, self._signer)
            if cp_err is not None:
                raise LedgerIntegrityError(cp_err)
        check = verify_ledger_chain_core(
            self.path,
            anchor=anchor,
            settle=False,
            verifier=self._signer,
            checkpoint=stored_cp,
        )
        if not check.valid or (check.entry_count > 0 and check.ledger_format != "v2"):
            raise LedgerIntegrityError(
                f"Refusing to append to tampered audit ledger '{self.path}': "
                f"{check.reason or 'unexpected ledger format.'}"
            )
        self._next_seq = check.entry_count
        self._prev_hash = check.last_hash if check.last_hash is not None else GENESIS_PREV_HASH
        self._segment_index = check.segment_count
        self._rotated_segments = discover_ledger_segments(self.path)
        raw_active = read_regular_file_nofollow(self.path) if self.path.exists() else b""
        self._segment_entry_count = len(raw_active[:-1].split(b"\n")) if raw_active.endswith(b"\n") else 0
        self._sealed = check.sealed

    def _append_locked(
        self,
        event_dict: JsonObject,
        *,
        source: str,
        pre_sanitized: bool,
        allow_rotate: bool = True,
        is_seal: bool = False,
    ) -> CoreLedgerEntry:
        safe_event = (
            event_dict
            if pre_sanitized
            else _sanitize_json_event(
                event_dict,
                canary_tokens=self.canary_tokens,
                extra_redactor=self._extra_redactor,
            )
        )
        canonical_event = as_json_object(json.loads(canonical_json_bytes(safe_event).decode("utf-8")))

        if self.path is None:
            return self._write_entry(canonical_event, source=source, fd=None, size_before=0, is_seal=is_seal)

        if self._writer_lease is not None:
            self._writer_lease.ensure_held()
        if self._checkpoint_conflict is not None:
            raise LedgerIntegrityError(
                f"Audit checkpoint for '{self.path}' disagrees with this ledger ({self._checkpoint_conflict}); "
                "refusing further appends."
            )
        if allow_rotate:
            if self._rotation_incomplete:
                raise LedgerIntegrityError(
                    f"A segment rotation of audit ledger '{self.path}' did not complete; refusing to append. "
                    "Reopen the ledger to finish it."
                )
            self._last_rotation_entry = None

        # One open per append: the tail check, the write and the fsync all use this handle. Reopening the file to
        # compare its tail cost about 8 ms per append on Windows.
        fd = -1
        if self._held_ledger is not None:
            fd = self._held_ledger.get()
        else:
            _reject_symlink_path(self.path)
            fd = _open_private_fd(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
        try:
            if not self._fd_unchanged_since_last_write(fd):
                self._adopt_verified_tail(anchor=self.head)
            size_before = os.fstat(fd).st_size
            if allow_rotate and self._should_rotate_segment(size_before):
                current_raw = _read_all_fd(fd)
                if self._held_ledger is not None:
                    self._held_ledger.close()
                else:
                    os.close(fd)
                fd = -1
                try:
                    self._rotate_segment_locked(current_raw)
                except LedgerRotationBusyError:
                    # Nothing was moved (another handle holds the file open on Windows). Failing the append would
                    # turn every audited decision into an error until that handle closes; rotation only bounds
                    # segment size, so keep appending to the current segment and retry after a short backoff.
                    self._rotation_deferrals += 1
                    self._rotation_retry_at = time.monotonic() + _ROTATION_RETRY_BACKOFF_SECONDS
                else:
                    self._rotation_retry_at = 0.0
                if self._held_ledger is not None:
                    fd = self._held_ledger.get()
                else:
                    _reject_symlink_path(self.path)
                    fd = _open_private_fd(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
                size_before = os.fstat(fd).st_size
            return self._write_entry(canonical_event, source=source, fd=fd, size_before=size_before, is_seal=is_seal)
        finally:
            if self._held_ledger is None and fd >= 0:
                os.close(fd)

    def _write_entry(
        self,
        canonical_event: JsonObject,
        *,
        source: str,
        fd: int | None,
        size_before: int,
        is_seal: bool = False,
    ) -> CoreLedgerEntry:
        seq = self._next_seq
        prev_hash = self._prev_hash
        entry_hash = sha256_canonical(
            {
                "schema_version": LEDGER_SCHEMA_VERSION,
                "seq": seq,
                "prev_hash": prev_hash,
                "source": source,
                "event": canonical_event,
            }
        )
        entry_obj: JsonObject = {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "seq": seq,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "source": source,
            "event": canonical_event,
        }
        sig_obj: JsonObject | None = None
        if self._signer is not None:
            sig_obj = sign_entry(
                self._signer,
                schema_version=LEDGER_SCHEMA_VERSION,
                seq=seq,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                source=source,
            ).to_json_object()
            entry_obj["sig"] = sig_obj
        line_bytes = encode_ledger_line(entry_obj)
        line_text = line_bytes.decode("utf-8")

        # Hard defense-in-depth invariant: refuse to flush if any canary form survived sanitization.
        if self.canary_tokens and (
            any(canary in line_text for canary in self.canary_tokens)
            or any_canary_present(line_text, self.canary_tokens)
            or any_canary_present_in_json(entry_obj, self.canary_tokens)
        ):
            raise RuntimeError("Audit redaction invariant violated: canary value survived sanitization.")

        if fd is not None:
            payload_line = line_bytes + b"\n"
            view = memoryview(payload_line)
            while view:
                written = os.write(fd, view)  # O_APPEND: always at the end, whatever the read offset
                view = view[written:]
            os.fsync(fd)
            self._known_size = size_before + len(payload_line)
            self._known_tail = payload_line
            self._segment_entry_count += 1
        elif self._sink is not None:
            self._sink.write(line_text + "\n")
            self._sink.flush()

        self._next_seq = seq + 1
        self._prev_hash = entry_hash
        self._sealed = is_seal

        if self._checkpoint_store is not None:
            ts_utc = self._now_fn().astimezone(UTC).isoformat().replace("+00:00", "Z")
            cp = build_checkpoint(
                seq=seq,
                entry_hash=entry_hash,
                entry_count=seq + 1,
                segment_count=self._segment_index,
                sealed=is_seal,
                updated_at_utc=ts_utc,
                signer=self._signer,
            )
            # The entry is already durable, so a failed checkpoint save must not fail this append: callers would
            # treat a committed audit record as an error. A transient I/O error is retried by the next save (which
            # carries a later seq); a conflicting or regressed checkpoint refuses further appends instead.
            try:
                self._checkpoint_store.save(cp)
            except LedgerIntegrityError as exc:
                self._checkpoint_error = self._checkpoint_conflict = str(exc)
                warnings.warn(f"Audit checkpoint conflict after seq {seq}: {exc}", RuntimeWarning, stacklevel=2)
            except OSError as exc:
                self._checkpoint_error = str(exc)
                warnings.warn(f"Audit checkpoint save failed after seq {seq}: {exc}", RuntimeWarning, stacklevel=2)
            else:
                self._checkpoint_error = None

        return CoreLedgerEntry(
            schema_version=LEDGER_SCHEMA_VERSION,
            seq=seq,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            source=source,
            event=canonical_event,
            sig=sig_obj,
        )

    def append(
        self,
        event_dict: JsonObject,
        *,
        source: str | None = None,
        pre_sanitized: bool = False,
    ) -> CoreLedgerEntry:
        """Sanitize, chain, verify zero canary leakage, persist, and fsync one v2 ledger entry."""
        eff_source = self.source if source is None else source
        if eff_source not in LEDGER_SOURCES:
            raise ValueError(f"Unsupported ledger source: {eff_source!r}")
        if self._closed:
            raise LedgerIntegrityError("Audit ledger handle is closed.")

        observer = self._on_append_ms
        t0 = time.perf_counter() if observer is not None else 0.0
        with self._thread_lock:
            entry = self._run_with_os_lock(
                lambda: self._append_locked(event_dict, source=eff_source, pre_sanitized=pre_sanitized)
            )
        if observer is not None:
            # The entry is already durable. A failing metrics hook must not turn a committed audit write into an
            # error: callers would treat the audited action as failed (refunding grants, retrying, returning 500).
            with contextlib.suppress(Exception):
                observer((time.perf_counter() - t0) * 1000.0)
        return entry


class AuditLedger:
    """
    Append-only, redacted, hash-chained `schema_version = 2` Airlock flight recorder (`audit.jsonl`).

    Backed by `CoreAuditLedger(source="airlock")` with Pydantic `ZoneEvent` / `AuditLedgerEntry` contracts.
    """

    def __init__(
        self,
        path: Path,
        *,
        canary_tokens: tuple[str, ...] = (),
        redactor: Callable[[str], str] | None = None,
        anchor: LedgerAnchor | None = None,
        exclusive_writer: bool = False,
        max_segment_bytes: int | None = None,
        max_segment_entries: int | None = None,
        signer: LedgerSigningKey | None = None,
        checkpoint_store: CheckpointStore | None = None,
        seal_on_close: bool = False,
        record_recovery: bool = False,
        key_migration: LedgerKeyMigration | None = None,
    ) -> None:
        self._core = CoreAuditLedger(
            path,
            source="airlock",
            canary_tokens=canary_tokens,
            redactor=redactor,
            anchor=anchor,
            create_empty=False,
            exclusive_writer=exclusive_writer,
            max_segment_bytes=max_segment_bytes,
            max_segment_entries=max_segment_entries,
            signer=signer,
            checkpoint_store=checkpoint_store,
            seal_on_close=seal_on_close,
            record_recovery=record_recovery,
            key_migration=key_migration,
        )
        self.path = path
        self.canary_tokens = self._core.canary_tokens

    @property
    def next_seq(self) -> int:
        return self._core.next_seq

    @property
    def prev_hash(self) -> str:
        return self._core.prev_hash

    @property
    def head(self) -> LedgerAnchor | None:
        """`(seq, entry_hash)` of the last entry this instance knows of; persist outside the file as an anchor."""
        return self._core.head

    @property
    def segment_index(self) -> int:
        return self._core.segment_index

    @property
    def rotated_segments(self) -> tuple[Path, ...]:
        return self._core.rotated_segments

    @property
    def is_signed(self) -> bool:
        return self._core.is_signed

    @property
    def has_checkpoint(self) -> bool:
        return self._core.has_checkpoint

    def seal(self, *, reason: str = "Clean ledger shutdown.") -> AuditLedgerEntry | None:
        from mellyn.core.schemas import AuditLedgerEntry, LedgerSignature, ZoneEvent

        entry = self._core.seal(reason=reason)
        if entry is None:
            return None
        return AuditLedgerEntry(
            schema_version=LEDGER_SCHEMA_VERSION,
            seq=entry.seq,
            prev_hash=entry.prev_hash,
            entry_hash=entry.entry_hash,
            source="airlock",
            event=ZoneEvent.model_validate(entry.event),
            sig=LedgerSignature.model_validate(entry.sig) if entry.sig is not None else None,
        )

    def close(self) -> None:
        self._core.close()

    @property
    def rotated_legacy_path(self) -> Path | None:
        return self._core.rotated_legacy_path

    @property
    def rotated_legacy_format(self) -> str | None:
        return self._core.rotated_legacy_format

    def record(
        self,
        event: ZoneEvent,
        *,
        raw_artifact: JsonValue | bytes | None = None,
    ) -> AuditLedgerEntry:
        """
        Compute `artifact_sha256` from `raw_artifact` (if supplied), redact all secrets and
        canaries in `event`, hash-chain, verify zero canary leakage, append to disk, and flush+fsync.
        """
        from mellyn.core.schemas import AuditLedgerEntry, LedgerSignature, ZoneEvent

        if raw_artifact is None:
            computed_artifact_sha = event.artifact_sha256
        elif isinstance(raw_artifact, bytes):
            computed_artifact_sha = hashlib.sha256(raw_artifact).hexdigest()
        else:
            computed_artifact_sha = sha256_exact(raw_artifact)

        safe_event = _sanitize_event(
            event,
            artifact_sha256=computed_artifact_sha,
            canary_tokens=self.canary_tokens,
            extra_redactor=self._core._extra_redactor,
        )
        canonical_event_obj = json.loads(
            canonical_json_bytes(as_json_object(safe_event.model_dump(mode="json"))).decode("utf-8")
        )
        canonical_event = ZoneEvent.model_validate(canonical_event_obj)
        entry = self._core.append(
            as_json_object(canonical_event.model_dump(mode="json")),
            source="airlock",
            pre_sanitized=True,
        )
        return AuditLedgerEntry(
            schema_version=LEDGER_SCHEMA_VERSION,
            seq=entry.seq,
            prev_hash=entry.prev_hash,
            entry_hash=entry.entry_hash,
            source="airlock",
            event=canonical_event,
            sig=LedgerSignature.model_validate(entry.sig) if entry.sig is not None else None,
        )
