"""
Cryptographic ledger verifier for `audit.jsonl` inside `mellyn.ir_lab`.

Strict DAG invariant: imports ONLY from `mellyn.core` (+ stdlib / pydantic).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from mellyn.core.audit_signing import LedgerCheckpoint, LedgerVerifier
from mellyn.core.audit_storage import LedgerAnchor, is_link_or_junction, read_regular_file_nofollow
from mellyn.core.audit_verify import (
    CoreLedgerVerification,
    _coerce_end_proof,
    read_and_verify_ledger_chain_core,
    verify_ledger_bytes_core,
)
from mellyn.core.schemas import EndProofKind, LedgerFormat


class ChainVerificationReport(BaseModel):
    """Structured cryptographic verification report pinning invalid `seq` and 1-based line numbers."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    valid: bool
    ledger_path: str
    entry_count: int = Field(ge=0)
    last_seq: int | None = None
    last_hash: str | None = None
    first_invalid_seq: int | None = None
    first_invalid_line: int | None = None
    reason: str | None = None
    # False when no external anchor was supplied: entries deleted from the END of the ledger (or a ledger rewritten
    # from genesis) still verify as a valid chain, so a "valid" result does not rule those out.
    anchored: bool = False
    ledger_format: LedgerFormat | None = None
    segment_count: int = Field(default=1, ge=1)
    end_proven: bool = False
    end_proof: EndProofKind = "none"
    signed: bool = False
    signature_verified: bool = False
    sealed: bool = False
    key_id: str | None = None
    checkpointed: bool = False


def _coerce_ledger_format(raw: str | None) -> LedgerFormat | None:
    if raw == "empty":
        return "empty"
    if raw == "v2":
        return "v2"
    if raw == "v1_airlock":
        return "v1_airlock"
    if raw == "v1_gateway":
        return "v1_gateway"
    if raw == "pre_chain":
        return "pre_chain"
    return None


def _report_from_core(
    check: CoreLedgerVerification,
    *,
    ledger_path: str,
    anchor: LedgerAnchor | None,
    checkpoint: LedgerCheckpoint | None = None,
) -> ChainVerificationReport:
    first_invalid_line = (
        check.first_invalid_line
        if check.first_invalid_line is not None
        else (check.first_invalid_seq + 1 if (not check.valid and check.first_invalid_seq is not None) else None)
    )
    return ChainVerificationReport(
        valid=check.valid,
        ledger_path=ledger_path,
        entry_count=check.entry_count,
        last_seq=check.last_seq,
        last_hash=check.last_hash,
        first_invalid_seq=check.first_invalid_seq,
        first_invalid_line=first_invalid_line,
        reason=check.reason,
        anchored=anchor is not None,
        ledger_format=_coerce_ledger_format(check.ledger_format),
        segment_count=check.segment_count,
        end_proven=check.end_proven,
        end_proof=_coerce_end_proof(check.end_proof),
        signed=check.signed,
        signature_verified=check.signature_verified,
        sealed=check.sealed,
        key_id=check.key_id,
        checkpointed=checkpoint is not None,
    )


def verify_chain_bytes(
    raw_bytes: bytes,
    *,
    ledger_path: str,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
) -> ChainVerificationReport:
    """Verify ledger bytes already read into memory (via the unified `mellyn.core.audit` verifier)."""
    check = verify_ledger_bytes_core(
        raw_bytes,
        anchor=anchor,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
    )
    return _report_from_core(check, ledger_path=ledger_path, anchor=anchor, checkpoint=checkpoint)


def _invalid_report(
    path: Path,
    reason: str,
    *,
    anchor: LedgerAnchor | None,
    checkpoint: LedgerCheckpoint | None = None,
) -> ChainVerificationReport:
    return ChainVerificationReport(
        valid=False,
        ledger_path=str(path),
        entry_count=0,
        first_invalid_seq=0,
        first_invalid_line=1,
        reason=reason,
        anchored=anchor is not None,
        checkpointed=checkpoint is not None,
    )


def read_and_verify_chain(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
) -> tuple[ChainVerificationReport, bytes | None]:
    """
    Read `path` (plus any contiguous `.seg-NNNNNN` predecessors) via `O_NOFOLLOW` and verify those bytes.
    Refuses symlink/junction ledger paths fail-closed and returns the report plus exact verified bytes.
    """
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        return (
            _invalid_report(
                path,
                f"Refusing symlink audit ledger path '{path}'.",
                anchor=anchor,
                checkpoint=checkpoint,
            ),
            None,
        )
    if not path.is_file():
        return (
            _invalid_report(path, "Audit ledger does not exist.", anchor=anchor, checkpoint=checkpoint),
            None,
        )
    check, raw_bytes = read_and_verify_ledger_chain_core(
        path,
        anchor=anchor,
        read_fn=read_regular_file_nofollow,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
    )
    return _report_from_core(check, ledger_path=str(path), anchor=anchor, checkpoint=checkpoint), raw_bytes


def verify_chain(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
) -> ChainVerificationReport:
    """Verify an `audit.jsonl` ledger from genesis (`v2`, `v1_airlock`, `v1_gateway`) via `core.audit`."""
    report, _ = read_and_verify_chain(
        path,
        anchor=anchor,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
    )
    return report


__all__ = ["ChainVerificationReport", "read_and_verify_chain", "verify_chain", "verify_chain_bytes"]
