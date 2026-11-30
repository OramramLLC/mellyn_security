"""Mellyn core primitives: Unicode/JSON canonicalization, stdlib scanner/redaction core, and lazy audit schemas."""

from __future__ import annotations

import importlib
from typing import Any

from mellyn.core.normalize import (
    JsonObject,
    JsonScalar,
    JsonValue,
    canonical_json_bytes,
    exact_json_bytes,
    has_invisible_unicode,
    is_invisible_codepoint,
    normalize_str,
    normalize_value,
    sha256_canonical,
    sha256_exact,
    strip_invisible,
)
from mellyn.core.scan_canary import (
    canary_present,
    redact_canary_in_text,
)
from mellyn.core.scan_secrets import redact_core_secrets

_AUDIT_EXPORTS = frozenset(
    {
        "AuditLedger",
        "CoreAuditLedger",
        "CoreLedgerEntry",
        "CoreLedgerVerification",
        "LEDGER_SCHEMA_VERSION",
        "LedgerAnchor",
        "LedgerIntegrityError",
        "verify_ledger",
        "verify_ledger_bytes",
        "verify_ledger_bytes_core",
        "verify_ledger_file_core",
    }
)
_SCHEMA_EXPORTS = frozenset(
    {
        "AAD_CONTAINMENT_CONFIRMED_RULE_ID",
        "AuditLedgerEntry",
        "GENESIS_PREV_HASH",
        "LedgerFormat",
        "LedgerSource",
        "LedgerVerification",
        "RedactionKind",
        "RedactionRecord",
        "SESSION_STARTED_RULE_ID",
        "Severity",
        "Verdict",
        "Zone",
        "ZoneEvent",
    }
)


def __getattr__(name: str) -> Any:
    if name in _AUDIT_EXPORTS:
        return getattr(importlib.import_module("mellyn.core.audit"), name)
    if name in _SCHEMA_EXPORTS:
        return getattr(importlib.import_module("mellyn.core.schemas"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AAD_CONTAINMENT_CONFIRMED_RULE_ID",
    "AuditLedger",
    "AuditLedgerEntry",
    "CoreAuditLedger",
    "CoreLedgerEntry",
    "CoreLedgerVerification",
    "GENESIS_PREV_HASH",
    "JsonObject",
    "JsonScalar",
    "JsonValue",
    "LEDGER_SCHEMA_VERSION",
    "LedgerAnchor",
    "LedgerFormat",
    "LedgerIntegrityError",
    "LedgerSource",
    "LedgerVerification",
    "RedactionKind",
    "RedactionRecord",
    "SESSION_STARTED_RULE_ID",
    "Severity",
    "Verdict",
    "Zone",
    "ZoneEvent",
    "canonical_json_bytes",
    "canary_present",
    "exact_json_bytes",
    "has_invisible_unicode",
    "is_invisible_codepoint",
    "normalize_str",
    "normalize_value",
    "redact_canary_in_text",
    "redact_core_secrets",
    "sha256_canonical",
    "sha256_exact",
    "strip_invisible",
    "verify_ledger",
    "verify_ledger_bytes",
    "verify_ledger_bytes_core",
    "verify_ledger_file_core",
]
