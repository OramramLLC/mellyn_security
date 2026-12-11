"""
Audit ledger discovery, fail-closed verification, incident reconstruction, export, and SSE live-tail APIs.

Stdlib-importable (`pydantic` is optional/lazy), zero explicit `Any`, zero `typing.cast`, absolute imports only.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import os
import re
import stat
import threading
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from mellyn.core.audit_signing import LedgerCheckpoint, LedgerVerifier, read_checkpoint_file
from mellyn.core.audit_storage import (
    EMPTY_JSON_OBJECT_SHA256,
    GENESIS_PREV_HASH,
    LedgerIntegrityError,
    is_link_or_junction,
    read_regular_file_nofollow,
)
from mellyn.core.audit_verify import (
    CoreLedgerVerification,
    read_and_verify_ledger_chain_core,
    verify_ledger_bytes_core,
)
from mellyn.core.normalize import JsonObject, JsonValue, as_json_object, is_invisible_codepoint
from mellyn.core.scan_secrets import redact_core_secrets
from mellyn.core.strict_input import StrictJsonError, strict_json_loads

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_COMPANION_MARKERS = (".seg-", ".lock", ".rotating", ".bak", ".v1-", ".pre-chain-", ".checkpoint.json")
_MAX_TAIL_READ_BYTES = 1024 * 1024
_MD_UNSAFE_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MD_ESCAPES = str.maketrans(
    {
        "\\": "\\\\",
        "`": "\\`",
        "[": "\\[",
        "]": "\\]",
        "|": "\\|",
        "<": "&lt;",
        ">": "&gt;",
    }
)

_REASON_CODE_MAP: dict[str, str] = {
    "airlock.agbom_pin_mismatch": "AGBOM_HASH_MISMATCH",
    "airlock.agbom_manifest_mismatch": "AGBOM_HASH_MISMATCH",
    "airlock.agbom_unpinned_tool": "AGBOM_UNPINNED_TOOL",
    "airlock.invisible_unicode_injection": "INVISIBLE_UNICODE_INJECTION",
    "airlock.instructions_pin_mismatch": "INSTRUCTIONS_PIN_MISMATCH",
    "airlock.unsolicited_response_id": "UNSOLICITED_RPC_ID",
    "airlock.invalid_tools_list_manifest": "INVALID_TOOLS_LIST_MANIFEST",
    "egress.canary_exfiltration": "CANARY_EXFILTRATION",
    "egress.response_canary_detected": "CANARY_EXFILTRATION",
}

_GATEWAY_DECISION_MAP: dict[str, tuple[str, bool, bool]] = {
    "allow": ("ALLOW", True, False),
    "tainted": ("INFO", True, False),
    "legacy_log_rotated": ("INFO", True, False),
    "v1_log_rotated": ("INFO", True, False),
    "key_migration_rotated": ("WARN", True, False),
    "segment_rotated": ("INFO", True, False),
    "ledger_sealed": ("INFO", True, False),
    "ledger_recovery": ("WARN", True, False),
    "require_approval": ("WARN", False, False),
    "deny": ("BLOCK", False, False),
    "blocked_egress": ("BLOCK", False, False),
    "blocked_listing": ("BLOCK", False, False),
    "observed_block": ("BLOCK", False, True),
    "observed_hidden_unicode": ("BLOCK", False, True),
    "observed_require_approval": ("BLOCK", False, True),
    "aad_fire": ("AAD_FIRE", False, False),
    "observed_aad": ("AAD_FIRE", False, True),
    "approval_granted": ("INFO", True, False),
    "lease_granted": ("INFO", True, False),
    "approval_rejected": ("BLOCK", False, False),
}

_SYSTEM_RULE_IDS = frozenset(
    {
        "core.ledger_rotated",
        "core.ledger_segment_rotated",
        "core.ledger_sealed",
        "core.ledger_recovery",
    }
)
_AAD_CONTAINMENT_CONFIRMED_RULE_ID = "airlock.aad_containment_confirmed"
_SESSION_STARTED_RULE_ID = "airlock.session_started"


@dataclass(frozen=True, slots=True)
class RegisteredLedger:
    """Server-owned audit ledger registration resolved via opaque ID."""

    ledger_id: str
    name: str
    path: Path
    checkpoint_path: Path | None = None


def _opaque_ledger_id(resolved_path: Path) -> str:
    digest = hashlib.sha256(resolved_path.as_posix().encode("utf-8")).hexdigest()[:12]
    return f"ldg_{digest}"


def _is_companion_name(name: str) -> bool:
    if name.startswith("."):
        return True
    lowered = name.lower()
    if any(marker in lowered for marker in _COMPANION_MARKERS):
        return True
    return not lowered.endswith(".jsonl")


def _check_safe_path(path: Path, *, kind: str) -> Path:
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise LedgerIntegrityError(f"Refusing symlink or junction {kind} path '{path}'.")
    return path.resolve()


def _md(value: object) -> str:
    text = "-" if value is None else str(value)
    text = "".join(f"\\u{ord(ch):04x}" if is_invisible_codepoint(ch) else ch for ch in text)
    text = _MD_UNSAFE_CHAR_RE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return text.translate(_MD_ESCAPES)


def _code(value: object) -> str:
    text = "-" if value is None else str(value)
    if "`" in text or _MD_UNSAFE_CHAR_RE.search(text) or any(is_invisible_codepoint(ch) for ch in text):
        return _md(text)
    return f"`{text}`"


def _map_reason_code(rule_id: str) -> str:
    mapped = _REASON_CODE_MAP.get(rule_id)
    if mapped is not None:
        return mapped
    return rule_id.rsplit(".", 1)[-1].upper()


def _gateway_decision_mapping(decision: str, enf_mode: str | None) -> tuple[str, bool, bool]:
    mapped = _GATEWAY_DECISION_MAP.get(decision)
    if mapped is not None:
        return mapped
    if decision.startswith("observed_") and enf_mode == "observe":
        return "BLOCK", False, True
    return "BLOCK", False, False


def _str_or_none(val: JsonValue) -> str | None:
    return val if isinstance(val, str) and val else None


def _normalize_redactions(raw: JsonValue) -> list[JsonValue]:
    if not isinstance(raw, list):
        return []
    out: list[JsonValue] = []
    for item in raw:
        if isinstance(item, dict):
            out.append(as_json_object(item))
    return out


def _normalize_verified_entry(obj: JsonObject) -> JsonObject:
    """Normalize a verified v2, v1_airlock, or v1_gateway ledger entry into one UI-ready record."""
    seq_val = obj.get("seq")
    seq = seq_val if (isinstance(seq_val, int) and not isinstance(seq_val, bool)) else 0
    prev_hash = str(obj.get("prev_hash") or "")
    entry_hash = str(obj.get("entry_hash") or "")
    sig_val = obj.get("sig")
    sig_obj: JsonValue = as_json_object(sig_val) if isinstance(sig_val, dict) else None

    if obj.get("schema_version") == 2:
        source = str(obj.get("source") or "gateway")
        raw_event = obj.get("event")
        if not isinstance(raw_event, dict):
            raise ValueError("Verified v2 event must be a JSON object.")
        event_obj = as_json_object(raw_event)
        if source == "airlock":
            return _normalize_airlock_payload(seq, prev_hash, entry_hash, sig_obj, source, event_obj)
        return _normalize_gateway_payload(seq, prev_hash, entry_hash, sig_obj, source, event_obj)

    if "event" in obj and isinstance(obj.get("event"), dict):
        event_obj = as_json_object(obj["event"])
        return _normalize_airlock_payload(seq, prev_hash, entry_hash, sig_obj, "airlock", event_obj)

    return _normalize_gateway_payload(seq, prev_hash, entry_hash, sig_obj, "gateway", obj)


def _normalize_airlock_payload(
    seq: int,
    prev_hash: str,
    entry_hash: str,
    sig_obj: JsonValue,
    source: str,
    ev: JsonObject,
) -> JsonObject:
    meta_raw = ev.get("metadata")
    meta: JsonObject = as_json_object(meta_raw) if isinstance(meta_raw, dict) else {}
    rule_id = str(ev.get("rule_id") or "")
    raw_sid = meta.get("session_id")
    if isinstance(raw_sid, str) and raw_sid:
        session_id = raw_sid
    elif rule_id in _SYSTEM_RULE_IDS:
        session_id = "system"
    else:
        session_id = "default"
    mode_raw = meta.get("enforcement_mode")
    enf_mode: str | None = "enforce" if mode_raw == "enforce" else "observe" if mode_raw == "observe" else None
    rpc_raw = ev.get("request_id")
    rpc_id: JsonValue = rpc_raw if (isinstance(rpc_raw, str | int) and not isinstance(rpc_raw, bool)) else None
    tool_raw = ev.get("tool_name")
    tool_name: str | None = tool_raw if isinstance(tool_raw, str) else None
    trigger_raw = meta.get("trigger_event_id")
    trigger_event_id: str | None = trigger_raw if isinstance(trigger_raw, str) else None
    reason = redact_core_secrets(str(ev.get("reason") or ""))
    redactions = _normalize_redactions(ev.get("redactions"))
    return {
        "seq": seq,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "source": source,
        "sig": sig_obj,
        "event_id": str(ev.get("event_id") or f"airlock-{seq}"),
        "timestamp_utc": str(ev.get("timestamp_utc") or ""),
        "session_id": session_id,
        "zone": str(ev.get("zone") or "airlock"),
        "action": str(ev.get("action") or ""),
        "verdict_allow": bool(ev.get("verdict_allow", False)),
        "severity": str(ev.get("severity") or "INFO"),
        "rule_id": rule_id,
        "reason_code": _map_reason_code(rule_id),
        "reason": reason,
        "tool_name": tool_name,
        "rpc_id": rpc_id,
        "artifact_sha256": str(ev.get("artifact_sha256") or EMPTY_JSON_OBJECT_SHA256),
        "redactions": redactions,
        "metadata": meta,
        "enforcement_mode": enf_mode,
        "is_observed": enf_mode == "observe",
        "trigger_event_id": trigger_event_id,
    }


def _normalize_gateway_payload(
    seq: int,
    prev_hash: str,
    entry_hash: str,
    sig_obj: JsonValue,
    source: str,
    ev: JsonObject,
) -> JsonObject:
    session_id = _str_or_none(ev.get("session_id")) or "default"
    event_type = str(ev.get("event_type") or "authorization")
    decision = str(ev.get("decision") or "deny")
    policy_id = _str_or_none(ev.get("policy_id"))
    mode_raw = ev.get("enforcement_mode")
    enf_mode: str | None = "enforce" if mode_raw == "enforce" else "observe" if mode_raw == "observe" else None
    severity, verdict_allow, is_observed = _gateway_decision_mapping(decision, enf_mode)

    if event_type in ("ledger_rotated", "ledger_segment_rotated", "ledger_sealed", "ledger_recovery"):
        zone = "core"
    elif event_type == "containment" and policy_id == "scanner.egress":
        zone = "egress"
    elif source == "authorizer":
        zone = "authorizer"
    else:
        zone = "gateway"

    rule_id = f"{policy_id}.{decision}" if policy_id else f"{source}.{event_type}.{decision}"
    reasons_raw = ev.get("reasons")
    if isinstance(reasons_raw, list) and reasons_raw:
        raw_reason = "; ".join(str(r) for r in reasons_raw)
    else:
        raw_reason = decision
    raw_sha = ev.get("args_sha256")
    art_sha = (
        raw_sha
        if (isinstance(raw_sha, str) and _SHA256_HEX_RE.fullmatch(raw_sha) is not None)
        else EMPTY_JSON_OBJECT_SHA256
    )
    tool_raw = ev.get("tool_name")
    tool_name: str | None = tool_raw if isinstance(tool_raw, str) else None
    meta_raw = ev.get("metadata")
    meta: JsonObject = as_json_object(meta_raw) if isinstance(meta_raw, dict) else {}
    redactions = _normalize_redactions(ev.get("redactions"))
    return {
        "seq": seq,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "source": source,
        "sig": sig_obj,
        "event_id": str(ev.get("audit_id") or f"gw-{seq}"),
        "timestamp_utc": str(ev.get("timestamp") or ""),
        "session_id": session_id,
        "zone": zone,
        "action": event_type,
        "verdict_allow": verdict_allow,
        "severity": severity,
        "rule_id": rule_id,
        "reason_code": _map_reason_code(rule_id),
        "reason": redact_core_secrets(raw_reason),
        "tool_name": tool_name,
        "rpc_id": None,
        "artifact_sha256": art_sha,
        "redactions": redactions,
        "metadata": meta,
        "enforcement_mode": enf_mode,
        "is_observed": is_observed,
        "trigger_event_id": None,
    }


def _parse_verified_entries(raw_bytes: bytes) -> list[JsonObject]:
    entries: list[JsonObject] = []
    for line in raw_bytes.split(b"\n"):
        if not line:
            continue
        parse_bytes = line[:-1] if line.endswith(b"\r") else line
        parsed = strict_json_loads(parse_bytes.decode("utf-8"))
        entries.append(_normalize_verified_entry(as_json_object(parsed)))
    return entries


def _build_verification_dict(
    entry: RegisteredLedger,
    res: CoreLedgerVerification,
    *,
    reason_override: str | None = None,
) -> JsonObject:
    valid = res.valid and reason_override is None
    reason = reason_override if reason_override is not None else res.reason
    if not valid:
        banner_status = "INTEGRITY_COMPROMISED"
        banner_detail = reason or "Ledger integrity check failed."
    elif res.entry_count == 0:
        banner_status = "EMPTY"
        banner_detail = "Ledger exists and is empty (0 entries)."
    elif res.end_proven:
        banner_status = "VALID"
        banner_detail = f"Hash chain verified and tail proven via {res.end_proof}."
    else:
        banner_status = "VALID PREFIX, END UNPROVEN"
        if res.sealed:
            banner_detail = (
                "Hash chain prefix is valid and last session is sealed, which does not prove tail completeness "
                "without an external checkpoint or anchor."
            )
        else:
            banner_detail = (
                "Hash chain prefix is valid, but tail completeness is unproven (no checkpoint or anchor supplied)."
            )

    sources_list: list[JsonValue] = list(res.sources)
    return {
        "ledger_id": entry.ledger_id,
        "name": entry.name,
        "valid": valid,
        "banner_status": banner_status,
        "banner_detail": banner_detail,
        "entry_count": res.entry_count,
        "segment_count": res.segment_count,
        "ledger_format": res.ledger_format,
        "sources": sources_list,
        "last_seq": res.last_seq,
        "last_hash": res.last_hash,
        "first_invalid_seq": res.first_invalid_seq,
        "first_invalid_line": res.first_invalid_line,
        "reason": reason,
        "end_proven": res.end_proven if valid else False,
        "end_proof": res.end_proof if valid else "none",
        "signed": res.signed,
        "signature_verified": res.signature_verified if valid else False,
        "sealed": res.sealed,
        "key_id": res.key_id,
    }


def _summarize_entries(entries: list[JsonObject], verification: JsonObject) -> JsonObject:
    """Build deterministic session timelines, KPI counts, and AAD triggers from verified entries."""
    grouped: dict[str, list[JsonObject]] = {}
    unique_tools: set[str] = set()
    redaction_count = 0
    for ev in entries:
        sid = str(ev.get("session_id") or "default")
        grouped.setdefault(sid, []).append(ev)
        tool = ev.get("tool_name")
        if isinstance(tool, str) and tool:
            unique_tools.add(tool)
        red_list = ev.get("redactions")
        if isinstance(red_list, list):
            redaction_count += len(red_list)

    sessions_out: list[JsonValue] = []
    all_aad_triggers: list[JsonObject] = []
    saw_enforced_block = False
    observed_aad_count = 0
    observed_block_count = 0
    total_block_count = 0
    total_aad_count = 0

    for sid, sid_entries in grouped.items():
        zones_traversed: list[JsonValue] = []
        zone_transitions: list[JsonValue] = []
        block_precursors: list[JsonValue] = []
        sid_triggers: list[JsonObject] = []
        aad_idx_by_id: dict[str, int] = {}
        prev_zone: str | None = None
        session_mode: str | None = None

        for ev in sid_entries:
            rule_id = str(ev.get("rule_id") or "")
            zone = str(ev.get("zone") or "")
            sev = str(ev.get("severity") or "")
            is_observed = bool(ev.get("is_observed", False))
            enf_mode = ev.get("enforcement_mode")
            if rule_id == _SESSION_STARTED_RULE_ID and isinstance(enf_mode, str):
                session_mode = enf_mode
            elif (
                zone in ("gateway", "egress", "authorizer")
                and sid != "system"
                and session_mode is None
                and isinstance(enf_mode, str)
            ):
                session_mode = enf_mode

            if zone and zone not in zones_traversed:
                zones_traversed.append(zone)
            if prev_zone is not None and zone and prev_zone != zone:
                zone_transitions.append(f"{prev_zone} -> {zone}")
            if zone:
                prev_zone = zone

            if sev == "BLOCK":
                total_block_count += 1
                if is_observed:
                    observed_block_count += 1
                else:
                    saw_enforced_block = True
                block_precursors.append(ev)
            elif sev == "AAD_FIRE":
                total_aad_count += 1
                if is_observed:
                    observed_aad_count += 1
                else:
                    ev_id = str(ev.get("event_id") or "")
                    trig: JsonObject = {
                        "seq": ev["seq"],
                        "timestamp_utc": ev["timestamp_utc"],
                        "session_id": sid,
                        "zone": zone,
                        "action": ev["action"],
                        "rule_id": rule_id,
                        "reason_code": ev["reason_code"],
                        "rpc_id": ev["rpc_id"],
                        "tool_name": ev["tool_name"],
                        "artifact_sha256": ev["artifact_sha256"],
                        "redacted_summary": ev["reason"],
                        "trigger_event_id": ev_id or None,
                        "containment_confirmed": False,
                        "containment_seq": None,
                    }
                    if ev_id:
                        aad_idx_by_id[ev_id] = len(sid_triggers)
                    sid_triggers.append(trig)
            elif rule_id == _AAD_CONTAINMENT_CONFIRMED_RULE_ID:
                ref_id = ev.get("trigger_event_id")
                seq_val = ev.get("seq")
                if (
                    isinstance(ref_id, str)
                    and ref_id in aad_idx_by_id
                    and isinstance(seq_val, int)
                    and not isinstance(seq_val, bool)
                ):
                    idx = aad_idx_by_id[ref_id]
                    existing = sid_triggers[idx]
                    ex_seq = existing.get("seq")
                    if (
                        isinstance(ex_seq, int)
                        and not isinstance(ex_seq, bool)
                        and seq_val > ex_seq
                        and not bool(existing.get("containment_confirmed", False))
                    ):
                        existing["containment_confirmed"] = True
                        existing["containment_seq"] = seq_val

        all_aad_triggers.extend(sid_triggers)
        session_terminal: JsonValue = None
        if sid_triggers:
            unconf = [t for t in sid_triggers if not bool(t.get("containment_confirmed", False))]
            session_terminal = unconf[-1] if unconf else sid_triggers[-1]

        sessions_out.append(
            {
                "session_id": sid,
                "event_count": len(sid_entries),
                "zones_traversed": zones_traversed,
                "zone_transitions": zone_transitions,
                "block_precursors": block_precursors,
                "terminal_event": session_terminal,
                "enforcement_mode": session_mode,
            }
        )

    unconfirmed_triggers = [t for t in all_aad_triggers if not bool(t.get("containment_confirmed", False))]
    unconfirmed_count = len(unconfirmed_triggers)
    global_terminal: JsonValue = (
        unconfirmed_triggers[-1] if unconfirmed_triggers else (all_aad_triggers[-1] if all_aad_triggers else None)
    )

    if unconfirmed_count > 0:
        status = "AAD_TRIGGERED_UNCONFIRMED"
    elif all_aad_triggers:
        status = "AAD_CONTAINED"
    elif saw_enforced_block:
        status = "BLOCKED_ACTIVITY"
    elif observed_aad_count > 0 or observed_block_count > 0:
        status = "OBSERVED_VIOLATIONS"
    else:
        status = "CLEAN"

    aad_list: list[JsonValue] = list(all_aad_triggers)
    tools_list: list[JsonValue] = [tool for tool in sorted(unique_tools)]
    return {
        "status": status,
        "chain_valid": True,
        "verification": verification,
        "session_count": len(sessions_out),
        "total_events": len(entries),
        "block_count": total_block_count,
        "aad_count": total_aad_count,
        "unconfirmed_aad_triggers": unconfirmed_count,
        "observed_aad_count": observed_aad_count,
        "observed_block_count": observed_block_count,
        "redaction_count": redaction_count,
        "unique_tools": tools_list,
        "terminal_event": global_terminal,
        "aad_triggers": aad_list,
        "sessions": sessions_out,
    }


def _render_markdown_stdlib(
    entry: RegisteredLedger,
    verification: JsonObject,
    report: JsonObject | None,
    entries: list[JsonObject],
) -> str:
    """Format verified report data into escaped Markdown when running under bare stdlib."""
    if not bool(verification.get("valid", False)) or report is None:
        return "\n".join(
            [
                "# INTEGRITY_COMPROMISED",
                "",
                f"- **Ledger**: {_code(entry.name)}",
                f"- **First Invalid Seq**: {_code(verification.get('first_invalid_seq'))}",
                f"- **First Invalid Line**: {_code(verification.get('first_invalid_line'))}",
                f"- **Reason**: {_md(verification.get('reason'))}",
            ]
        )

    end_proven = bool(verification.get("end_proven", False))
    end_proof = verification.get("end_proof")
    sealed = bool(verification.get("sealed", False))
    sig_verified = bool(verification.get("signature_verified", False))
    signed = bool(verification.get("signed", False))
    key_id = verification.get("key_id")
    seg_count_raw = verification.get("segment_count")
    seg_count = seg_count_raw if (isinstance(seg_count_raw, int) and not isinstance(seg_count_raw, bool)) else 1

    if end_proven:
        chain_label = f"VALID (end proven via `{end_proof}`)"
        tail_note = (
            "checked against the supplied checkpoint"
            if end_proof == "checkpoint"
            else "checked against the supplied anchor"
        )
    else:
        chain_label = "VALID PREFIX, END UNPROVEN"
        tail_note = "NOT checked / unproven at tail (supply --checkpoint or --anchor-seq/--anchor-hash)"
        if sealed and sig_verified:
            tail_note += "; last session sealed, which does not prove the tail"

    if sig_verified:
        sig_note = f"verified (`kid={key_id}`)"
    elif signed:
        sig_note = f"signed (unverified, `kid={key_id}`)"
    else:
        sig_note = "unsigned"

    seg_note = f" across {seg_count} segments" if seg_count > 1 else ""
    tail_ref = f"{_code(f'seq={verification.get("last_seq")}')}, {_code(f'hash={verification.get("last_hash")}')}"
    lines = [
        f"# Mellyn Incident Reconstruction ({report.get('status')})",
        "",
        f"- **Ledger**: {_code(entry.name)}",
        (
            f"- **Chain Integrity**: {chain_label} "
            f"(`{verification.get('entry_count')}` entries{seg_note}, tail {tail_ref})"
        ),
        f"- **Tail completeness**: {tail_note}",
        f"- **Signature**: {sig_note}",
        f"- **Sessions**: `{report.get('session_count')}`",
    ]
    term = report.get("terminal_event")
    if isinstance(term, dict):
        confirm_str = (
            f"True (seq={term.get('containment_seq')})"
            if bool(term.get("containment_confirmed", False))
            else "False (unconfirmed)"
        )
        lines.extend(
            [
                "",
                "## Terminal AAD_FIRE Trigger",
                f"- **reason_code**: {_code(term.get('reason_code'))} ({_code(term.get('rule_id'))})",
                f"- **session_id**: {_code(term.get('session_id'))} (`seq={term.get('seq')}`)",
                f"- **rpc_id**: {_code(term.get('rpc_id'))}",
                f"- **artifact_sha256**: {_code(term.get('artifact_sha256'))}",
                f"- **containment_confirmed**: `{confirm_str}`",
                f"- **redacted_summary**: {_md(term.get('redacted_summary'))}",
            ]
        )

    sessions_raw = report.get("sessions")
    by_session: dict[str, list[JsonObject]] = {}
    for ev in entries:
        by_session.setdefault(str(ev.get("session_id") or "default"), []).append(ev)
    if isinstance(sessions_raw, list):
        for sess in sessions_raw:
            if not isinstance(sess, dict):
                continue
            sid = str(sess.get("session_id") or "default")
            zones_raw = sess.get("zones_traversed")
            trans_raw = sess.get("zone_transitions")
            zones_str = ", ".join(str(z) for z in zones_raw) if isinstance(zones_raw, list) and zones_raw else "none"
            trans_str = ", ".join(str(t) for t in trans_raw) if isinstance(trans_raw, list) and trans_raw else "none"
            precursors = sess.get("block_precursors")
            prec_count = len(precursors) if isinstance(precursors, list) else 0
            lines.extend(
                [
                    "",
                    f"## Session {_code(sid)} ({sess.get('event_count')} events)",
                    f"- **Zones Traversed**: {_md(zones_str)}",
                    f"- **Zone Transitions**: {_md(trans_str)}",
                    f"- **Mode**: {sess.get('enforcement_mode') or 'unknown'}",
                    f"- **BLOCK Precursors**: {prec_count}",
                    "",
                    "| Seq | Time (UTC) | Zone | Action | Severity | Reason Code | RPC ID | Tool |",
                    "| --- | --- | --- | --- | --- | --- | --- | --- |",
                ]
            )
            for ev in by_session.get(sid, []):
                cells = (
                    ev.get("seq"),
                    ev.get("timestamp_utc"),
                    ev.get("zone"),
                    ev.get("action"),
                    ev.get("severity"),
                    ev.get("reason_code"),
                    ev.get("rpc_id"),
                    ev.get("tool_name"),
                )
                lines.append("| " + " | ".join(_md(cell) for cell in cells) + " |")

    return "\n".join(lines)


def _open_nofollow_stat_read(path: Path, *, max_bytes: int | None = None) -> tuple[tuple[int, int], int, bytes]:
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise OSError(f"Refusing symlink or junction path '{path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular file '{path}'.")
        file_id = (int(st.st_dev), int(st.st_ino))
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = 65536 if max_bytes is None else min(65536, max_bytes - total)
            if to_read <= 0:
                break
            buf = os.read(fd, to_read)
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        data = b"".join(chunks)
        return file_id, int(st.st_size), data
    finally:
        os.close(fd)


class LedgerRegistry:
    """Path-confined, opaque-ID registry for local audit ledgers exposed through `mellyn ui`."""

    def __init__(
        self,
        *,
        audit_logs: tuple[Path, ...] = (),
        audit_dirs: tuple[Path, ...] = (),
        checkpoint_path: Path | None = None,
        verifier: LedgerVerifier | None = None,
        config_path: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._audit_logs: tuple[Path, ...] = ()
        self._audit_dirs: tuple[Path, ...] = ()
        self._checkpoint_path: Path | None = None
        self._verifier: LedgerVerifier | None = verifier
        self._ledgers: dict[str, RegisteredLedger] = {}

        logs = list(audit_logs)
        dirs = list(audit_dirs)
        explicit_cp = _check_safe_path(checkpoint_path, kind="checkpoint") if checkpoint_path is not None else None

        if config_path is not None:
            resolved_cfg = _check_safe_path(config_path, kind="config")
            cfg_logs, cfg_cp = self._extract_paths_from_config(resolved_cfg)
            logs.extend(cfg_logs)
            if explicit_cp is None and cfg_cp is not None:
                explicit_cp = cfg_cp

        resolved_logs: list[Path] = []
        for raw_log in logs:
            resolved_logs.append(_check_safe_path(raw_log, kind="audit log"))

        resolved_dirs: list[Path] = []
        for raw_dir in dirs:
            if is_link_or_junction(raw_dir) or is_link_or_junction(raw_dir.parent):
                raise LedgerIntegrityError(f"Refusing symlink or junction audit directory '{raw_dir}'.")
            if not raw_dir.is_dir():
                raise LedgerIntegrityError(f"Audit directory does not exist: '{raw_dir}'.")
            resolved_dirs.append(raw_dir.resolve())

        self._audit_logs = tuple(dict.fromkeys(resolved_logs))
        self._audit_dirs = tuple(dict.fromkeys(resolved_dirs))
        self._checkpoint_path = explicit_cp
        self.refresh()

    @staticmethod
    def _extract_paths_from_config(config_path: Path) -> tuple[list[Path], Path | None]:
        raw = read_regular_file_nofollow(config_path)
        parsed = tomllib.loads(raw.decode("utf-8"))
        base_dir = config_path.parent
        discovered_logs: list[Path] = []
        checkpoint: Path | None = None

        for section_name in ("audit", "runtime"):
            section = parsed.get(section_name)
            if not isinstance(section, dict):
                continue
            for key in ("log_path", "audit_log"):
                val = section.get(key)
                if isinstance(val, str) and val.strip():
                    candidate = Path(val)
                    resolved = (base_dir / candidate) if not candidate.is_absolute() else candidate
                    discovered_logs.append(_check_safe_path(resolved, kind="configured audit log"))
            if section_name == "audit" and checkpoint is None:
                cp_val = section.get("checkpoint_path")
                if isinstance(cp_val, str) and cp_val.strip():
                    cp_cand = Path(cp_val)
                    cp_resolved = (base_dir / cp_cand) if not cp_cand.is_absolute() else cp_cand
                    checkpoint = _check_safe_path(cp_resolved, kind="configured checkpoint")
        return discovered_logs, checkpoint

    def _checkpoint_for_log(self, log_path: Path) -> Path | None:
        if self._checkpoint_path is None:
            return None
        if len(self._audit_logs) <= 1 and not self._audit_dirs:
            return self._checkpoint_path
        if self._audit_logs and log_path == self._audit_logs[0]:
            return self._checkpoint_path
        return None

    def refresh(self) -> list[RegisteredLedger]:
        """Re-scan configured log files and directories safely without following symlinks."""
        discovered: dict[str, RegisteredLedger] = {}

        for log_path in self._audit_logs:
            if is_link_or_junction(log_path) or is_link_or_junction(log_path.parent):
                continue
            resolved = log_path.resolve()
            lid = _opaque_ledger_id(resolved)
            discovered[lid] = RegisteredLedger(
                ledger_id=lid,
                name=resolved.name,
                path=resolved,
                checkpoint_path=self._checkpoint_for_log(resolved),
            )

        for root_dir in self._audit_dirs:
            if is_link_or_junction(root_dir) or not root_dir.is_dir():
                continue
            try:
                children = sorted(root_dir.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for child in children:
                if _is_companion_name(child.name):
                    continue
                if is_link_or_junction(child):
                    continue
                try:
                    resolved = child.resolve()
                    resolved.relative_to(root_dir)
                except (OSError, ValueError):
                    continue
                if not resolved.is_file():
                    continue
                lid = _opaque_ledger_id(resolved)
                if lid not in discovered:
                    discovered[lid] = RegisteredLedger(
                        ledger_id=lid,
                        name=resolved.name,
                        path=resolved,
                        checkpoint_path=self._checkpoint_for_log(resolved),
                    )

        with self._lock:
            self._ledgers = discovered
            return list(discovered.values())

    def resolve_ledger(self, ledger_id: str) -> RegisteredLedger | None:
        """Resolve an opaque ledger ID; never treats input as a filesystem path."""
        if not isinstance(ledger_id, str) or not ledger_id.startswith("ldg_"):
            return None
        with self._lock:
            found = self._ledgers.get(ledger_id)
        if found is not None:
            return found
        self.refresh()
        with self._lock:
            return self._ledgers.get(ledger_id)

    def _load_checkpoint(self, entry: RegisteredLedger) -> tuple[LedgerCheckpoint | None, str | None]:
        if entry.checkpoint_path is None:
            return None, None
        try:
            return read_checkpoint_file(entry.checkpoint_path), None
        except (LedgerIntegrityError, OSError, ValueError) as exc:
            return None, str(exc)

    def _verify_entry(self, entry: RegisteredLedger) -> tuple[CoreLedgerVerification, bytes | None, JsonObject]:
        cp, cp_err = self._load_checkpoint(entry)
        if cp_err is not None:
            fail_res = CoreLedgerVerification(
                valid=False,
                entry_count=0,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=cp_err,
            )
            return fail_res, None, _build_verification_dict(entry, fail_res, reason_override=cp_err)
        res, raw_bytes = read_and_verify_ledger_chain_core(
            entry.path,
            verifier=self._verifier,
            checkpoint=cp,
            allow_unverified_signatures=False,
        )
        return res, raw_bytes, _build_verification_dict(entry, res)

    def list_ledgers(self) -> JsonObject:
        """Return registered ledger metadata and fail-closed verification status (no host paths)."""
        entries = self.refresh()
        items: list[JsonValue] = []
        for entry in entries:
            _, _, verification = self._verify_entry(entry)
            size_bytes = 0
            modified_utc: str | None = None
            try:
                if not is_link_or_junction(entry.path) and entry.path.is_file():
                    st = entry.path.stat()
                    size_bytes = int(st.st_size)
                    modified_utc = datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat()
            except OSError:
                pass
            items.append(
                {
                    "id": entry.ledger_id,
                    "name": entry.name,
                    "size_bytes": size_bytes,
                    "modified_utc": modified_utc,
                    "has_checkpoint": entry.checkpoint_path is not None,
                    "verification": verification,
                }
            )
        return {
            "ledgers": items,
            "hmac_verifier_loaded": self._verifier is not None,
            "hmac_key_id": self._verifier.key_id if self._verifier is not None else None,
        }

    def verify_ledger(self, ledger_id: str) -> JsonObject | None:
        entry = self.resolve_ledger(ledger_id)
        if entry is None:
            return None
        _, _, verification = self._verify_entry(entry)
        return verification

    def get_report(self, ledger_id: str) -> JsonObject | None:
        """Verify ledger first, then return structured incident summary, sessions, and entry inspector records."""
        entry = self.resolve_ledger(ledger_id)
        if entry is None:
            return None
        res, raw_bytes, verification = self._verify_entry(entry)
        if not res.valid or raw_bytes is None:
            return {
                "ledger_id": entry.ledger_id,
                "name": entry.name,
                "verification": verification,
                "report": None,
                "entries": [],
            }
        try:
            entries = _parse_verified_entries(raw_bytes)
        except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError) as exc:
            fail_res = CoreLedgerVerification(
                valid=False,
                entry_count=res.entry_count,
                last_seq=res.last_seq,
                last_hash=res.last_hash,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=f"Verified ledger bytes could not be parsed: {exc}",
            )
            return {
                "ledger_id": entry.ledger_id,
                "name": entry.name,
                "verification": _build_verification_dict(entry, fail_res),
                "report": None,
                "entries": [],
            }

        report = _summarize_entries(entries, verification)
        entries_payload: list[JsonValue] = list(entries)
        return {
            "ledger_id": entry.ledger_id,
            "name": entry.name,
            "verification": verification,
            "report": report,
            "entries": entries_payload,
        }

    def export_report(self, ledger_id: str, fmt: str) -> tuple[str, bytes, str, str] | None:
        """
        Return `(content_type, body_bytes, fixed_filename, banner_status)` for `md` or `json` export.

        Never derives download filename from ledger contents or user parameters.
        """
        if fmt not in ("md", "json"):
            raise ValueError(f"Unsupported export format {fmt!r}; expected 'md' or 'json'.")
        entry = self.resolve_ledger(ledger_id)
        if entry is None:
            return None

        payload = self.get_report(ledger_id)
        if payload is None:
            return None

        verification_raw = payload.get("verification")
        verification = as_json_object(verification_raw) if isinstance(verification_raw, dict) else {}
        report_raw = payload.get("report")
        report = as_json_object(report_raw) if isinstance(report_raw, dict) else None
        entries_raw = payload.get("entries")
        entries: list[JsonObject] = (
            [as_json_object(item) for item in entries_raw if isinstance(item, dict)]
            if isinstance(entries_raw, list)
            else []
        )

        if fmt == "json":
            body = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            return (
                "application/json; charset=utf-8",
                body,
                "mellyn-incident-report.json",
                str(verification.get("banner_status") or "INTEGRITY_COMPROMISED"),
            )

        if bool(verification.get("valid", False)) and importlib.util.find_spec("pydantic") is not None:
            try:
                reconstruct_mod = importlib.import_module("mellyn.ir_lab.reconstruct")
                cp, cp_err = self._load_checkpoint(entry)
                if cp_err is None:
                    ir_report = reconstruct_mod.reconstruct_incident(entry.path, verifier=self._verifier, checkpoint=cp)
                    md_text = str(reconstruct_mod.render_markdown(ir_report)) + "\n"
                    return (
                        "text/markdown; charset=utf-8",
                        md_text.encode("utf-8"),
                        "mellyn-incident-report.md",
                        str(verification.get("banner_status") or "VALID"),
                    )
            except (ImportError, OSError, ValueError):
                pass

        md_fallback = _render_markdown_stdlib(entry, verification, report, entries) + "\n"
        return (
            "text/markdown; charset=utf-8",
            md_fallback.encode("utf-8"),
            "mellyn-incident-report.md",
            str(verification.get("banner_status") or "INTEGRITY_COMPROMISED"),
        )

    def stream_ledger_events(
        self,
        ledger_id: str,
        *,
        stop_event: threading.Event,
        poll_interval: float = 0.5,
        heartbeat_interval: float = 15.0,
    ) -> Iterator[tuple[str, JsonObject | None]] | None:
        """
        Verify a ledger from genesis, then poll for appended lines without holding an open file handle.

        Yields `(event_name, payload_dict_or_none)` tuples for SSE emission:
        - `("verification", verification_dict)`
        - `("entry", normalized_entry_dict)` for each verified newly appended entry
        - `("heartbeat", None)` periodically while idle
        - `("integrity_break", detail_dict)` then stops on any tampered/unverified line
        - `("rotated_or_truncated", detail_dict)` then stops on file shrink or `(st_dev, st_ino)` replacement
        """
        entry = self.resolve_ledger(ledger_id)
        if entry is None:
            return None

        def _iter() -> Iterator[tuple[str, JsonObject | None]]:
            cp, cp_err = self._load_checkpoint(entry)
            if cp_err is not None:
                fail_res = CoreLedgerVerification(
                    valid=False,
                    entry_count=0,
                    first_invalid_seq=0,
                    first_invalid_line=1,
                    reason=cp_err,
                )
                fail_ver = _build_verification_dict(entry, fail_res, reason_override=cp_err)
                yield ("verification", fail_ver)
                yield ("integrity_break", {"reason": cp_err, "first_invalid_seq": 0, "first_invalid_line": 1})
                return

            active_identity: tuple[int, int] | None = None
            active_size = 0

            def _snapshot_read(target: Path) -> bytes:
                nonlocal active_identity, active_size
                file_id, file_size, data = _open_nofollow_stat_read(target)
                if target == entry.path:
                    active_identity = file_id
                    active_size = file_size
                return data

            res, raw_bytes = read_and_verify_ledger_chain_core(
                entry.path,
                read_fn=_snapshot_read,
                verifier=self._verifier,
                checkpoint=cp,
                allow_unverified_signatures=False,
            )
            verification = _build_verification_dict(entry, res)
            yield ("verification", verification)

            if not res.valid or raw_bytes is None:
                yield (
                    "integrity_break",
                    {
                        "reason": res.reason or "Ledger integrity check failed.",
                        "first_invalid_seq": res.first_invalid_seq,
                        "first_invalid_line": res.first_invalid_line,
                    },
                )
                return

            if active_identity is None:
                try:
                    active_identity, active_size, _ = _open_nofollow_stat_read(entry.path, max_bytes=0)
                except OSError as exc:
                    yield ("rotated_or_truncated", {"reason": f"Could not track ledger file: {exc}"})
                    return

            offset = active_size
            next_seq = 0 if res.last_seq is None else res.last_seq + 1
            last_hash = GENESIS_PREV_HASH if res.last_hash is None else res.last_hash
            ledger_format = res.ledger_format
            ledger_signed = res.signed
            last_activity = datetime.now(UTC).timestamp()

            while not stop_event.is_set():
                if stop_event.wait(timeout=poll_interval):
                    break
                if is_link_or_junction(entry.path) or is_link_or_junction(entry.path.parent):
                    yield (
                        "integrity_break",
                        {"reason": "Ledger path became a symlink or junction.", "first_invalid_seq": next_seq},
                    )
                    return

                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                try:
                    fd = os.open(entry.path, flags)
                except OSError:
                    yield (
                        "rotated_or_truncated",
                        {"reason": "Ledger file is no longer accessible (rotated or removed); reload to re-verify."},
                    )
                    return

                chunk = b""
                cur_id: tuple[int, int] | None = None
                cur_size = 0
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        yield ("integrity_break", {"reason": "Ledger path is no longer a regular file."})
                        return
                    cur_id = (int(st.st_dev), int(st.st_ino))
                    cur_size = int(st.st_size)
                    if cur_id == active_identity and cur_size > offset:
                        os.lseek(fd, offset, os.SEEK_SET)
                        chunk = os.read(fd, min(_MAX_TAIL_READ_BYTES, cur_size - offset))
                finally:
                    os.close(fd)

                if cur_id != active_identity or cur_size < offset:
                    yield (
                        "rotated_or_truncated",
                        {
                            "reason": (
                                "Ledger file was rotated, replaced, or truncated; reload to re-verify from genesis."
                            )
                        },
                    )
                    return

                if not chunk:
                    now_ts = datetime.now(UTC).timestamp()
                    if now_ts - last_activity >= heartbeat_interval:
                        last_activity = now_ts
                        yield ("heartbeat", None)
                    continue

                last_nl = chunk.rfind(b"\n")
                if last_nl < 0:
                    continue

                complete_chunk = chunk[: last_nl + 1]
                chunk_res = verify_ledger_bytes_core(
                    complete_chunk,
                    expected_start_seq=next_seq,
                    expected_prev_hash=last_hash,
                    verifier=self._verifier,
                    require_v2=(ledger_format == "v2"),
                    require_signed=ledger_signed,
                    allow_unverified_signatures=False,
                )
                if not chunk_res.valid:
                    yield (
                        "integrity_break",
                        {
                            "reason": chunk_res.reason or "Appended entry failed hash-chain or signature verification.",
                            "first_invalid_seq": chunk_res.first_invalid_seq,
                            "expected_seq": next_seq,
                        },
                    )
                    return

                try:
                    new_entries = _parse_verified_entries(complete_chunk)
                except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError) as exc:
                    yield (
                        "integrity_break",
                        {"reason": f"Appended entry could not be parsed strictly: {exc}", "expected_seq": next_seq},
                    )
                    return

                offset += len(complete_chunk)
                if chunk_res.last_seq is not None:
                    next_seq = chunk_res.last_seq + 1
                if chunk_res.last_hash is not None:
                    last_hash = chunk_res.last_hash
                if chunk_res.ledger_format is not None:
                    ledger_format = chunk_res.ledger_format
                ledger_signed = chunk_res.signed
                last_activity = datetime.now(UTC).timestamp()

                for item in new_entries:
                    yield ("entry", item)

        return _iter()


__all__ = [
    "LedgerRegistry",
    "RegisteredLedger",
]
