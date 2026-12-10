"""
Stdlib-only cryptographic signing (HMAC-SHA256) and monotonic checkpoint primitives
for the unified `mellyn.core.audit` v2 ledger.

Zero Pydantic imports, zero third-party dependencies, and zero explicit `Any`.
Designed around `LedgerSigner` / `LedgerVerifier` protocols so asymmetric signers
(e.g. Ed25519) can be added later without changing the ledger or checkpoint envelope.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from mellyn.core.audit_storage import (
    LedgerIntegrityError,
    _fsync_parent_dir,
    _open_private_fd,
    _reject_symlink_path,
    _rotate_aside,
    is_link_or_junction,
    read_regular_file_nofollow,
)
from mellyn.core.normalize import JsonObject, canonical_json_bytes
from mellyn.core.strict_input import strict_json_loads

HMAC_SHA256_ALGORITHM: Literal["hmac-sha256"] = "hmac-sha256"
SUPPORTED_SIGNING_ALGORITHMS: frozenset[str] = frozenset({HMAC_SHA256_ALGORITHM})
MIN_HMAC_KEY_BYTES: int = 32
CHECKPOINT_SCHEMA_VERSION: Literal[1] = 1

ENTRY_SIG_DOMAIN: bytes = b"mellyn-ledger-entry-v1\x00"
CHECKPOINT_SIG_DOMAIN: bytes = b"mellyn-ledger-checkpoint-v1\x00"

AUDIT_HMAC_KEY_ENV: str = "MELLYN_AUDIT_HMAC_KEY"
AUDIT_HMAC_KEY_FILE_ENV: str = "MELLYN_AUDIT_HMAC_KEY_FILE"
AUDIT_CHECKPOINT_PATH_ENV: str = "MELLYN_AUDIT_CHECKPOINT_PATH"
AUDIT_SEAL_ON_CLOSE_ENV: str = "MELLYN_AUDIT_SEAL_ON_CLOSE"
# One-restart key migration: archive an existing ledger written before the HMAC key was enabled (unsigned) or
# under the previous key, after verifying it, instead of refusing to start. Unset these once the restart is done.
AUDIT_ADOPT_UNSIGNED_LEDGER_ENV: str = "MELLYN_AUDIT_ADOPT_UNSIGNED_LEDGER"
AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV: str = "MELLYN_AUDIT_HMAC_PREVIOUS_KEY_FILE"
ALLOW_EPHEMERAL_AUDIT_ENV: str = "MELLYN_ALLOW_EPHEMERAL_AUDIT"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SIG_KEYS = frozenset({"alg", "kid", "val"})
_CHECKPOINT_REQUIRED_KEYS = frozenset(
    {"schema_version", "seq", "entry_hash", "entry_count", "segment_count", "sealed", "updated_at_utc"}
)
_CHECKPOINT_ALL_KEYS = _CHECKPOINT_REQUIRED_KEYS | {"sig"}
_MAX_CHECKPOINT_BYTES = 64 * 1024
_MAX_KEY_FILE_BYTES = 16 * 1024


@dataclass(frozen=True)
class CoreLedgerSignature:
    """Detached per-entry or per-checkpoint cryptographic authentication tag."""

    alg: str
    kid: str
    val: str

    def to_json_object(self) -> JsonObject:
        return {"alg": self.alg, "kid": self.kid, "val": self.val}

    @classmethod
    def from_json_object(cls, obj: object) -> CoreLedgerSignature:
        if not isinstance(obj, dict) or obj.keys() != _SIG_KEYS:
            raise ValueError("Signature object must contain exact keys {'alg', 'kid', 'val'}.")
        alg = obj["alg"]
        kid = obj["kid"]
        val = obj["val"]
        if not isinstance(alg, str) or alg not in SUPPORTED_SIGNING_ALGORITHMS:
            raise ValueError(f"Unsupported audit signature algorithm: {alg!r}.")
        if not isinstance(kid, str) or _KEY_ID_RE.fullmatch(kid) is None:
            raise ValueError(f"Invalid audit signature key id: {kid!r}.")
        if not isinstance(val, str) or _SHA256_HEX_RE.fullmatch(val) is None:
            raise ValueError("Invalid audit signature value (expected 64-char lowercase hex digest).")
        return cls(alg=alg, kid=kid, val=val)


class LedgerSigner(Protocol):
    """Signing interface implemented by built-in HMAC-SHA256 and future asymmetric signers."""

    @property
    def algorithm(self) -> str: ...

    @property
    def key_id(self) -> str: ...

    def sign(self, message: bytes) -> str: ...


class LedgerVerifier(Protocol):
    """Verification interface implemented by built-in HMAC-SHA256 and future asymmetric verifiers."""

    @property
    def algorithm(self) -> str: ...

    @property
    def key_id(self) -> str: ...

    def verify(self, message: bytes, signature: str) -> bool: ...


class LedgerSigningKey(LedgerSigner, LedgerVerifier, Protocol):
    """Combined signer+verifier capability used by writers that verify existing entries on reopen."""


class HmacSha256Signer:
    """Zero-dependency HMAC-SHA256 signer/verifier for audit ledger entries and checkpoints."""

    def __init__(self, key: bytes | str, *, key_id: str | None = None) -> None:
        if isinstance(key, str):
            raw_key = key.encode("utf-8")
        elif isinstance(key, bytes):
            raw_key = key
        else:
            raise TypeError("HMAC audit key must be bytes or str.")
        if len(raw_key) < MIN_HMAC_KEY_BYTES:
            raise ValueError(f"Audit HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes (got {len(raw_key)} bytes).")
        if key_id is not None:
            if not isinstance(key_id, str) or _KEY_ID_RE.fullmatch(key_id) is None:
                raise ValueError(f"Invalid audit signing key_id: {key_id!r}.")
            resolved_kid = key_id
        else:
            digest = hashlib.sha256(b"mellyn-audit-key-id-v1:" + raw_key).hexdigest()[:16]
            resolved_kid = f"hmac-{digest}"

        self._key: bytes = raw_key
        self._key_id: str = resolved_kid

    @property
    def algorithm(self) -> str:
        return HMAC_SHA256_ALGORITHM

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign(self, message: bytes) -> str:
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def verify(self, message: bytes, signature: str) -> bool:
        if not isinstance(signature, str) or _SHA256_HEX_RE.fullmatch(signature) is None:
            return False
        expected = self.sign(message)
        return hmac.compare_digest(signature, expected)

    def __repr__(self) -> str:
        return f"HmacSha256Signer(algorithm={self.algorithm!r}, key_id={self._key_id!r})"


def entry_signature_message(
    *,
    schema_version: int,
    seq: int,
    prev_hash: str,
    entry_hash: str,
    source: str,
    alg: str,
    kid: str,
) -> bytes:
    """Build the domain-separated canonical byte payload authenticated for one ledger entry."""
    payload: JsonObject = {
        "schema_version": schema_version,
        "seq": seq,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "source": source,
        "alg": alg,
        "kid": kid,
    }
    return ENTRY_SIG_DOMAIN + canonical_json_bytes(payload)


def sign_entry(
    signer: LedgerSigner,
    *,
    schema_version: int,
    seq: int,
    prev_hash: str,
    entry_hash: str,
    source: str,
) -> CoreLedgerSignature:
    """Produce a detached `CoreLedgerSignature` binding an entry's sequence, chain hash, and source."""
    msg = entry_signature_message(
        schema_version=schema_version,
        seq=seq,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        source=source,
        alg=signer.algorithm,
        kid=signer.key_id,
    )
    return CoreLedgerSignature(alg=signer.algorithm, kid=signer.key_id, val=signer.sign(msg))


def verify_entry_signature(
    verifier: LedgerVerifier,
    sig: CoreLedgerSignature,
    *,
    schema_version: int,
    seq: int,
    prev_hash: str,
    entry_hash: str,
    source: str,
) -> str | None:
    """Verify one ledger entry's signature; return None when valid or a fail-closed reason string."""
    if sig.alg != verifier.algorithm:
        return f"Signature algorithm mismatch at seq {seq}: expected {verifier.algorithm!r}, found {sig.alg!r}."
    if sig.kid != verifier.key_id:
        return f"Signature key id mismatch at seq {seq}: expected {verifier.key_id!r}, found {sig.kid!r}."
    msg = entry_signature_message(
        schema_version=schema_version,
        seq=seq,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        source=source,
        alg=sig.alg,
        kid=sig.kid,
    )
    if not verifier.verify(msg, sig.val):
        return f"Invalid audit entry signature at seq {seq}: cryptographic verification failed."
    return None


@dataclass(frozen=True)
class LedgerCheckpoint:
    """Out-of-ledger monotonic high-water mark pinning tail sequence, hash, and seal state."""

    schema_version: int
    seq: int
    entry_hash: str
    entry_count: int
    segment_count: int
    sealed: bool
    updated_at_utc: str
    sig: CoreLedgerSignature | None = None


def checkpoint_signature_message(
    cp: LedgerCheckpoint,
    *,
    alg: str,
    kid: str,
) -> bytes:
    """Build the domain-separated canonical byte payload authenticated for a `LedgerCheckpoint`."""
    payload: JsonObject = {
        "schema_version": cp.schema_version,
        "seq": cp.seq,
        "entry_hash": cp.entry_hash,
        "entry_count": cp.entry_count,
        "segment_count": cp.segment_count,
        "sealed": cp.sealed,
        "updated_at_utc": cp.updated_at_utc,
        "alg": alg,
        "kid": kid,
    }
    return CHECKPOINT_SIG_DOMAIN + canonical_json_bytes(payload)


def build_checkpoint(
    *,
    seq: int,
    entry_hash: str,
    entry_count: int,
    segment_count: int,
    sealed: bool,
    updated_at_utc: str,
    signer: LedgerSigner | None = None,
) -> LedgerCheckpoint:
    """Construct (and optionally sign) a monotonic `LedgerCheckpoint`."""
    draft = LedgerCheckpoint(
        schema_version=CHECKPOINT_SCHEMA_VERSION,
        seq=seq,
        entry_hash=entry_hash,
        entry_count=entry_count,
        segment_count=segment_count,
        sealed=sealed,
        updated_at_utc=updated_at_utc,
        sig=None,
    )
    if signer is None:
        return draft
    msg = checkpoint_signature_message(draft, alg=signer.algorithm, kid=signer.key_id)
    sig = CoreLedgerSignature(alg=signer.algorithm, kid=signer.key_id, val=signer.sign(msg))
    return LedgerCheckpoint(
        schema_version=draft.schema_version,
        seq=draft.seq,
        entry_hash=draft.entry_hash,
        entry_count=draft.entry_count,
        segment_count=draft.segment_count,
        sealed=draft.sealed,
        updated_at_utc=draft.updated_at_utc,
        sig=sig,
    )


def verify_checkpoint_signature(cp: LedgerCheckpoint, verifier: LedgerVerifier | None) -> str | None:
    """Verify checkpoint authentication fail-closed against an optional verifier."""
    if cp.sig is None:
        if verifier is not None:
            return "Verification key supplied but checkpoint is unsigned."
        return None
    if verifier is None:
        return f"Checkpoint is signed (alg={cp.sig.alg!r}, kid={cp.sig.kid!r}) but no verification key was supplied."
    if cp.sig.alg != verifier.algorithm:
        return f"Checkpoint signature algorithm mismatch: expected {verifier.algorithm!r}, found {cp.sig.alg!r}."
    if cp.sig.kid != verifier.key_id:
        return f"Checkpoint signature key id mismatch: expected {verifier.key_id!r}, found {cp.sig.kid!r}."
    msg = checkpoint_signature_message(cp, alg=cp.sig.alg, kid=cp.sig.kid)
    if not verifier.verify(msg, cp.sig.val):
        return "Checkpoint signature verification failed."
    return None


def parse_checkpoint_bytes(raw: bytes) -> LedgerCheckpoint:
    """Strictly parse a serialized JSON checkpoint, failing closed with `LedgerIntegrityError`."""
    if not raw or len(raw) > _MAX_CHECKPOINT_BYTES:
        raise LedgerIntegrityError("Audit checkpoint file is empty or exceeds maximum size.")
    try:
        text = raw.decode("utf-8")
        obj = strict_json_loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise LedgerIntegrityError(f"Malformed audit checkpoint JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise LedgerIntegrityError("Audit checkpoint must be a JSON object.")
    keys = obj.keys()
    if not (_CHECKPOINT_REQUIRED_KEYS <= keys):
        raise LedgerIntegrityError("Audit checkpoint is missing required fields.")
    extra = keys - _CHECKPOINT_ALL_KEYS
    if extra:
        raise LedgerIntegrityError(f"Audit checkpoint contains unexpected fields: {', '.join(sorted(extra))}.")

    sv = obj["schema_version"]
    if isinstance(sv, bool) or sv != CHECKPOINT_SCHEMA_VERSION:
        raise LedgerIntegrityError(f"Unsupported audit checkpoint schema_version: {sv!r}.")

    seq = obj["seq"]
    entry_count = obj["entry_count"]
    segment_count = obj["segment_count"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise LedgerIntegrityError(f"Invalid audit checkpoint seq: {seq!r}.")
    if isinstance(entry_count, bool) or not isinstance(entry_count, int) or entry_count != seq + 1:
        raise LedgerIntegrityError(f"Invalid audit checkpoint entry_count {entry_count!r} for seq {seq}.")
    if isinstance(segment_count, bool) or not isinstance(segment_count, int) or segment_count < 1:
        raise LedgerIntegrityError(f"Invalid audit checkpoint segment_count: {segment_count!r}.")

    entry_hash = obj["entry_hash"]
    if not isinstance(entry_hash, str) or _SHA256_HEX_RE.fullmatch(entry_hash) is None:
        raise LedgerIntegrityError("Invalid audit checkpoint entry_hash.")

    sealed = obj["sealed"]
    if not isinstance(sealed, bool):
        raise LedgerIntegrityError("Audit checkpoint sealed field must be a boolean.")

    updated_at_utc = obj["updated_at_utc"]
    if not isinstance(updated_at_utc, str) or not updated_at_utc:
        raise LedgerIntegrityError("Audit checkpoint updated_at_utc must be a non-empty string.")

    sig: CoreLedgerSignature | None = None
    if "sig" in obj:
        try:
            sig = CoreLedgerSignature.from_json_object(obj["sig"])
        except ValueError as exc:
            raise LedgerIntegrityError(f"Invalid audit checkpoint signature: {exc}") from exc

    return LedgerCheckpoint(
        schema_version=sv,
        seq=seq,
        entry_hash=entry_hash,
        entry_count=entry_count,
        segment_count=segment_count,
        sealed=sealed,
        updated_at_utc=updated_at_utc,
        sig=sig,
    )


def serialize_checkpoint(cp: LedgerCheckpoint) -> bytes:
    """Serialize a `LedgerCheckpoint` as canonical single-line UTF-8 JSON."""
    payload: JsonObject = {
        "schema_version": cp.schema_version,
        "seq": cp.seq,
        "entry_hash": cp.entry_hash,
        "entry_count": cp.entry_count,
        "segment_count": cp.segment_count,
        "sealed": cp.sealed,
        "updated_at_utc": cp.updated_at_utc,
    }
    if cp.sig is not None:
        payload["sig"] = cp.sig.to_json_object()
    return canonical_json_bytes(payload) + b"\n"


class CheckpointStore(Protocol):
    """Out-of-ledger monotonic checkpoint storage interface."""

    def load(self) -> LedgerCheckpoint | None: ...

    def save(self, checkpoint: LedgerCheckpoint) -> None: ...

    def archive_aside(self, *, tag: str) -> Path | None: ...

    def owned_files(self) -> tuple[tuple[Path, tuple[str, ...]], ...]: ...


class FileCheckpointStore:
    """
    Atomic, `0o600`, symlink-refusing monotonic checkpoint store backed by a standalone JSON file.

    Intended to live on a separate mount or outside the audit log's write domain so truncating
    `audit.jsonl` cannot erase the checkpoint.
    """

    def __init__(self, path: Path) -> None:
        _reject_symlink_path(path)
        if path.exists() and path.is_dir():
            raise LedgerIntegrityError(f"Audit checkpoint path '{path}' is a directory.")
        self.path = path

    def load(self) -> LedgerCheckpoint | None:
        _reject_symlink_path(self.path)
        if not self.path.exists():
            return None
        if self.path.is_dir():
            raise LedgerIntegrityError(f"Audit checkpoint path '{self.path}' is a directory.")
        try:
            raw = read_regular_file_nofollow(self.path)
        except OSError as exc:
            raise LedgerIntegrityError(f"Could not read audit checkpoint '{self.path}': {exc}") from exc
        return parse_checkpoint_bytes(raw)

    def save(self, checkpoint: LedgerCheckpoint) -> None:
        _reject_symlink_path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _reject_symlink_path(self.path)

        existing = self.load()
        if existing is not None:
            if checkpoint.seq < existing.seq:
                raise LedgerIntegrityError(
                    f"Refusing non-monotonic checkpoint regression at '{self.path}': "
                    f"stored seq {existing.seq} > new seq {checkpoint.seq}."
                )
            if checkpoint.seq == existing.seq and not hmac.compare_digest(checkpoint.entry_hash, existing.entry_hash):
                raise LedgerIntegrityError(
                    f"Refusing conflicting checkpoint hash at seq {checkpoint.seq} in '{self.path}'."
                )
            if checkpoint.seq == existing.seq and existing.sealed and not checkpoint.sealed:
                raise LedgerIntegrityError(f"Refusing to unseal checkpoint at seq {checkpoint.seq} in '{self.path}'.")

        payload = serialize_checkpoint(checkpoint)
        tmp_path = self.path.with_name(f"{self.path.name}.tmp.{secrets.token_hex(8)}")
        _reject_symlink_path(tmp_path)
        fd = _open_private_fd(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            tmp_path.unlink(missing_ok=True)
            raise
        # Close before os.replace (required on Windows).
        os.close(fd)
        try:
            os.replace(tmp_path, self.path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        _fsync_parent_dir(self.path)

    def archive_aside(self, *, tag: str) -> Path | None:
        """Move the checkpoint to `<name>.<tag>-<UTC>` so a new ledger can start its own checkpoint at seq 0."""
        _reject_symlink_path(self.path)
        if not self.path.exists():
            return None
        target = _rotate_aside(self.path, tag=tag, now_fn=lambda: datetime.now(UTC))
        _fsync_parent_dir(self.path)
        return target

    def owned_files(self) -> tuple[tuple[Path, tuple[str, ...]], ...]:
        return ((self.path, ("", ".*")),)


def read_checkpoint_file(path: Path) -> LedgerCheckpoint:
    """Read and strictly validate a checkpoint file, failing closed when missing or malformed."""
    store = FileCheckpointStore(path)
    cp = store.load()
    if cp is None:
        raise LedgerIntegrityError(f"Audit checkpoint file does not exist: '{path}'.")
    return cp


def _read_hmac_key_file(path: Path) -> bytes:
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        raise ValueError(f"Refusing symlink or junction HMAC key file '{path}'.")
    if not path.is_file():
        raise ValueError(f"HMAC key file does not exist: '{path}'.")
    try:
        raw = read_regular_file_nofollow(path)
    except OSError as exc:
        raise ValueError(f"Could not read HMAC key file '{path}': {exc}") from exc
    if len(raw) > _MAX_KEY_FILE_BYTES:
        raise ValueError(f"HMAC key file '{path}' exceeds maximum key size ({_MAX_KEY_FILE_BYTES} bytes).")
    # Strip trailing line endings only so binary or whitespace-containing keys stay intact.
    return raw.rstrip(b"\r\n")


def load_hmac_signer_from_env(environ: Mapping[str, str] | None = None) -> HmacSha256Signer | None:
    """
    Load an `HmacSha256Signer` from `MELLYN_AUDIT_HMAC_KEY` or `MELLYN_AUDIT_HMAC_KEY_FILE`.

    Returns `None` when neither is configured. Fails closed if both are set or the key is weak/unreadable.
    """
    env = os.environ if environ is None else environ
    raw_val = env.get(AUDIT_HMAC_KEY_ENV, "")
    raw_file = env.get(AUDIT_HMAC_KEY_FILE_ENV, "").strip()
    has_val = bool(raw_val)
    has_file = bool(raw_file)
    if has_val and has_file:
        raise ValueError(f"Configure at most one of {AUDIT_HMAC_KEY_ENV} and {AUDIT_HMAC_KEY_FILE_ENV}, not both.")
    if has_file:
        key_bytes = _read_hmac_key_file(Path(raw_file))
        return HmacSha256Signer(key_bytes)
    if has_val:
        return HmacSha256Signer(raw_val)
    return None


@dataclass(frozen=True, slots=True)
class LedgerKeyMigration:
    """
    Operator opt-in to archive an existing ledger that was written unsigned (`previous_verifier=None`) or under a
    previous HMAC key, once it fully verifies under that old configuration, and start a new signed ledger.
    """

    previous_verifier: HmacSha256Signer | None


def load_ledger_key_migration_from_env(environ: Mapping[str, str] | None = None) -> LedgerKeyMigration | None:
    """
    Load a one-restart key migration from `MELLYN_AUDIT_ADOPT_UNSIGNED_LEDGER=1` or
    `MELLYN_AUDIT_HMAC_PREVIOUS_KEY_FILE`. Returns `None` when neither is set; fails closed if both are.
    """
    env = os.environ if environ is None else environ
    adopt_raw = env.get(AUDIT_ADOPT_UNSIGNED_LEDGER_ENV, "").strip()
    prev_file = env.get(AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV, "").strip()
    if adopt_raw not in ("", "0", "1"):
        raise ValueError(f"{AUDIT_ADOPT_UNSIGNED_LEDGER_ENV} must be '0' or '1', got {adopt_raw!r}.")
    if adopt_raw == "1" and prev_file:
        raise ValueError(
            f"Configure at most one of {AUDIT_ADOPT_UNSIGNED_LEDGER_ENV} and {AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV}."
        )
    if prev_file:
        return LedgerKeyMigration(previous_verifier=HmacSha256Signer(_read_hmac_key_file(Path(prev_file))))
    if adopt_raw == "1":
        return LedgerKeyMigration(previous_verifier=None)
    return None


def load_hmac_verifier_from_options(
    *,
    key_file: Path | None = None,
    key_env: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> HmacSha256Signer | None:
    """
    Load an HMAC verifier for CLI verification (`--hmac-key-file` or `--hmac-key-env`).

    If neither option is passed, falls back to `MELLYN_AUDIT_HMAC_KEY` / `MELLYN_AUDIT_HMAC_KEY_FILE`.
    Never accepts a raw key directly on CLI argv.
    """
    if key_file is not None and key_env is not None:
        raise ValueError("Supply at most one of --hmac-key-file and --hmac-key-env, not both.")
    env = os.environ if environ is None else environ
    if key_file is not None:
        return HmacSha256Signer(_read_hmac_key_file(key_file))
    if key_env is not None:
        env_name = key_env.strip()
        if not env_name:
            raise ValueError("--hmac-key-env must name a non-empty environment variable.")
        raw = env.get(env_name, "")
        if not raw:
            raise ValueError(f"Environment variable '{env_name}' named by --hmac-key-env is unset or empty.")
        return HmacSha256Signer(raw)
    return load_hmac_signer_from_env(env)
