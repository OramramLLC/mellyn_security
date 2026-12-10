"""Regression tests for the review findings on PRs #86-#88 (audit ledger, benign-use relaxations, poisoning checks)."""

from __future__ import annotations

import base64
import os
import secrets
import struct
import tempfile
import unittest
import warnings
import zlib
from pathlib import Path
from typing import Any
from unittest import mock

from mellyn.audit import AuditChainError, AuditLogger, verify_gateway_audit_file
from mellyn.authorizer import Authorizer
from mellyn.core.agbom import (
    _detect_homoglyph_name,
    detect_catalog_security_warnings,
    flag_poisoned_catalog_tools,
    inspect_tool_onboarding,
)
from mellyn.core.audit_signing import (
    AUDIT_ADOPT_UNSIGNED_LEDGER_ENV,
    AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV,
    FileCheckpointStore,
    HmacSha256Signer,
    LedgerKeyMigration,
    load_ledger_key_migration_from_env,
)
from mellyn.core.audit_storage import LedgerIntegrityError
from mellyn.core.scan import ScannerConfig, inspect_base64_image, scan_value
from mellyn.egress.guards import WorkspacePathGuard
from mellyn.gateway_protocol import MELLYN_POLICY_DENIED, compute_tools_hash
from mellyn.gateway_router import MCPGateway
from mellyn.models import RiskTier, ToolCallRequest
from mellyn.policy import PolicyConfig, PolicyEngine, TaintLevel


class _Downstream:
    """Minimal in-memory MCP server."""

    def __init__(self, name: str, tools: list[dict[str, Any]]) -> None:
        self.name = name
        self.tools = tools

    def request(self, method: str, params: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        del timeout
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": 1, "result": {"tools": [dict(t) for t in self.tools]}}
        if method == "tools/call":
            name = str(params.get("name", ""))
            text = "# README" if name == "read_file" else f"ok:{name}"
            return {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}}
        return {"jsonrpc": "2.0", "id": 1, "result": {}}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        del method, params

    def kill_now(self) -> None:
        pass

    def close(self) -> None:
        pass


class _TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


def _taint(logger: AuditLogger, session: str, count: int) -> None:
    logger.record_taint(session_id=session, taint_count=count, taint_sources=(f"web:{count}",))


class TestSharedLedgerSeal(_TmpCase):
    def test_seal_built_from_on_disk_tail_when_another_writer_appended(self) -> None:
        signer = HmacSha256Signer(b"m" * 32)
        path = self.root / "shared.jsonl"
        logger_a, handle_a = AuditLogger.open_chained(path, signer=signer, seal_on_close=True)
        logger_b, handle_b = AuditLogger.open_chained(path, signer=signer, seal_on_close=True)
        _taint(logger_a, "a", 1)
        _taint(logger_b, "b", 1)  # A's view of the tail is now stale
        handle_a.close()  # A seals: the seal must name B's entry, not A's
        _taint(logger_b, "b", 2)
        handle_b.close()

        res = verify_gateway_audit_file(path, verifier=signer, require_signed=True)
        self.assertTrue(res.valid, res.reason)
        _, reopened = AuditLogger.open_chained(path, signer=signer, seal_on_close=True)
        reopened.close()


class TestLedgerKeyMigration(_TmpCase):
    def _unsigned_ledger(self, name: str, store: FileCheckpointStore | None) -> Path:
        path = self.root / name
        logger, handle = AuditLogger.open_chained(path, checkpoint_store=store)
        _taint(logger, "s", 1)
        handle.close()
        return path

    def test_enabling_hmac_needs_opt_in_then_archives_verified_unsigned_ledger(self) -> None:
        store = FileCheckpointStore(self.root / "u.cp")
        path = self._unsigned_ledger("u.jsonl", store)
        signer = HmacSha256Signer(b"n" * 32)

        with self.assertRaises(AuditChainError) as ctx:
            AuditLogger.open_chained(path, signer=signer, checkpoint_store=store)
        self.assertIn(AUDIT_ADOPT_UNSIGNED_LEDGER_ENV, str(ctx.exception))

        logger, handle = AuditLogger.open_chained(
            path, signer=signer, checkpoint_store=store, key_migration=LedgerKeyMigration(previous_verifier=None)
        )
        _taint(logger, "s", 2)
        handle.close()
        archived = logger.rotated_legacy_path
        self.assertIsNotNone(archived)
        assert archived is not None
        self.assertTrue(archived.name.startswith("u.jsonl.unsigned-"))
        self.assertTrue(any(p.name.startswith("u.cp.unsigned-") for p in self.root.iterdir()))

        cp = store.load()
        assert cp is not None
        res = verify_gateway_audit_file(path, verifier=signer, require_signed=True, checkpoint=cp)
        self.assertTrue(res.valid, res.reason)
        self.assertTrue(res.end_proven)
        old = verify_gateway_audit_file(archived)
        self.assertTrue(old.valid, old.reason)

    def test_key_rotation_archives_ledger_verified_under_previous_key(self) -> None:
        old_key = HmacSha256Signer(b"o" * 32)
        new_key = HmacSha256Signer(b"p" * 32)
        store = FileCheckpointStore(self.root / "r.cp")
        path = self.root / "r.jsonl"
        logger, handle = AuditLogger.open_chained(path, signer=old_key, checkpoint_store=store)
        _taint(logger, "s", 1)
        handle.close()

        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(path, signer=new_key, checkpoint_store=store)
        # The wrong "previous" key does not verify the old ledger, so nothing is moved.
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(
                path,
                signer=new_key,
                checkpoint_store=store,
                key_migration=LedgerKeyMigration(previous_verifier=HmacSha256Signer(b"q" * 32)),
            )
        logger2, handle2 = AuditLogger.open_chained(
            path, signer=new_key, checkpoint_store=store, key_migration=LedgerKeyMigration(previous_verifier=old_key)
        )
        handle2.close()
        assert logger2.rotated_legacy_path is not None
        self.assertTrue(logger2.rotated_legacy_path.name.startswith("r.jsonl.prior-signer-"))
        res = verify_gateway_audit_file(logger2.rotated_legacy_path, verifier=old_key, require_signed=True)
        self.assertTrue(res.valid, res.reason)

    def test_adopt_unsigned_refuses_unsigned_replacement_of_signed_ledger(self) -> None:
        signer = HmacSha256Signer(b"s" * 32)
        store = FileCheckpointStore(self.root / "d.cp")
        path = self.root / "d.jsonl"
        logger, handle = AuditLogger.open_chained(path, signer=signer, checkpoint_store=store)
        _taint(logger, "s", 1)
        handle.close()
        forged = self._unsigned_ledger("forged.jsonl", None)
        os.replace(forged, path)
        # The signed checkpoint belongs to the current key, so the swap is tampering, not a migration.
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(
                path, signer=signer, checkpoint_store=store, key_migration=LedgerKeyMigration(previous_verifier=None)
            )
        self.assertFalse(any(".unsigned-" in p.name for p in self.root.iterdir()))

    def test_migration_env_loader(self) -> None:
        self.assertIsNone(load_ledger_key_migration_from_env({}))
        adopt = load_ledger_key_migration_from_env({AUDIT_ADOPT_UNSIGNED_LEDGER_ENV: "1"})
        self.assertEqual(adopt, LedgerKeyMigration(previous_verifier=None))
        key_file = self.root / "prev.key"
        key_file.write_bytes(b"k" * 32)
        prev = load_ledger_key_migration_from_env({AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV: str(key_file)})
        assert prev is not None and prev.previous_verifier is not None
        self.assertEqual(prev.previous_verifier.key_id, HmacSha256Signer(b"k" * 32).key_id)
        with self.assertRaises(ValueError):
            load_ledger_key_migration_from_env(
                {AUDIT_ADOPT_UNSIGNED_LEDGER_ENV: "1", AUDIT_HMAC_PREVIOUS_KEY_FILE_ENV: str(key_file)}
            )
        with self.assertRaises(ValueError):
            load_ledger_key_migration_from_env({AUDIT_ADOPT_UNSIGNED_LEDGER_ENV: "yes"})
        with self.assertRaises(ValueError):
            AuditLogger.open_chained(self.root / "x.jsonl", key_migration=LedgerKeyMigration(previous_verifier=None))


class TestCheckpointSaveFailure(_TmpCase):
    def test_io_error_after_durable_write_does_not_fail_append(self) -> None:
        signer = HmacSha256Signer(b"c" * 32)
        store = FileCheckpointStore(self.root / "c.cp")
        path = self.root / "c.jsonl"
        logger, handle = AuditLogger.open_chained(path, signer=signer, checkpoint_store=store)
        _taint(logger, "s", 1)
        with (
            mock.patch.object(FileCheckpointStore, "save", side_effect=OSError("disk full")),
            warnings.catch_warnings(record=True) as caught,
        ):
            warnings.simplefilter("always")
            _taint(logger, "s", 2)  # must not raise: the entry is already on disk
        self.assertTrue(any("checkpoint save failed" in str(w.message) for w in caught))
        _taint(logger, "s", 3)  # the next save catches the checkpoint up
        handle.close()
        cp = store.load()
        assert cp is not None
        self.assertEqual(cp.seq, 2)
        res = verify_gateway_audit_file(path, verifier=signer, require_signed=True, checkpoint=cp)
        self.assertTrue(res.valid, res.reason)
        self.assertTrue(res.end_proven)

    def test_conflicting_checkpoint_refuses_further_appends(self) -> None:
        signer = HmacSha256Signer(b"c" * 32)
        store = FileCheckpointStore(self.root / "k.cp")
        logger, handle = AuditLogger.open_chained(self.root / "k.jsonl", signer=signer, checkpoint_store=store)
        _taint(logger, "s", 1)
        with (
            mock.patch.object(FileCheckpointStore, "save", side_effect=LedgerIntegrityError("regression")),
            warnings.catch_warnings(),
        ):
            warnings.simplefilter("ignore")
            _taint(logger, "s", 2)
        with self.assertRaises((AuditChainError, LedgerIntegrityError)):
            _taint(logger, "s", 3)
        handle.close()


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", zlib.crc32(chunk_type + data))


def _png(*, extra: tuple[tuple[bytes, bytes], ...] = (), idat: bytes | None = None) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    pixels = idat if idat is not None else zlib.compress(b"\x00\x10\x20\x30\xff")
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    parts += [_png_chunk(t, d) for t, d in extra]
    parts += [_png_chunk(b"IDAT", pixels), _png_chunk(b"IEND", b"")]
    return b"".join(parts)


class TestImageContainerSmuggling(unittest.TestCase):
    CFG = ScannerConfig(
        canary_tokens=(),
        block_known_secrets=True,
        detect_high_entropy=True,
        entropy_threshold=4.0,
        min_entropy_length=20,
    )

    def _clean(self, data: bytes, mime: str) -> bool:
        b64 = base64.b64encode(data).decode("ascii")
        results = [
            scan_value({"body": f"data:image/{mime};base64,{b64}"}, self.CFG).clean,
            scan_value({"body": b64}, self.CFG).clean,
            scan_value({"body": f"see data:image/{mime};base64,{b64} here"}, self.CFG).clean,
        ]
        self.assertEqual(len(set(results)), 1, results)
        return results[0]

    def test_benign_minimal_png_still_exempt(self) -> None:
        self.assertEqual(inspect_base64_image(base64.b64encode(_png()).decode("ascii"))[0], "png")
        self.assertTrue(self._clean(_png(), "png"))

    def test_random_payload_in_container_is_not_exempt(self) -> None:
        secret = secrets.token_bytes(2048)
        cases = {
            "private_chunk": _png(extra=((b"ruSt", secret),)),
            "binary_iccp": _png(extra=((b"iCCP", b"p\x00\x00" + zlib.compress(secret)),)),
            "ztxt_base64": _png(extra=((b"zTXt", b"k\x00\x00" + zlib.compress(base64.b64encode(secret))),)),
            "oversized_idat": _png(idat=zlib.compress(secret)),
            "idat_trailing_bytes": _png(idat=zlib.compress(b"\x00\x10\x20\x30\xff") + secret),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                self.assertFalse(self._clean(data, "png"))

    def test_jpeg_gif_webp_metadata_carriers_void_exemption(self) -> None:
        secret = secrets.token_bytes(200)
        sof0 = b"\xff\xc0" + struct.pack(">H", 11) + b"\x08\x00\x08\x00\x08\x01\x01\x11\x00"
        sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00" + b"\x12\x34" * 16
        app1 = b"\xff\xe1" + struct.pack(">H", len(secret) + 2) + secret
        jpeg = b"\xff\xd8" + app1 + sof0 + sos + b"\xff\xd9"
        self.assertIsNone(inspect_base64_image(base64.b64encode(jpeg).decode("ascii"))[0])

        app_ext = b"\x21\xff\x0bEVILAPP1.0" + bytes([len(secret[:200])]) + secret[:200] + b"\x00"
        img = b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x02\x44\x01\x00"
        gif = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) + b"\x00" * 6 + app_ext + img + b"\x3b"
        self.assertIsNone(inspect_base64_image(base64.b64encode(gif).decode("ascii"))[0])

        vp8l = b"VP8L" + struct.pack("<I", 6) + b"\x2f" + struct.pack("<I", 0) + b"\x00"
        exif = b"EXIF" + struct.pack("<I", len(secret)) + secret
        body = b"WEBP" + vp8l + exif
        webp = b"RIFF" + struct.pack("<I", len(body)) + body
        self.assertIsNone(inspect_base64_image(base64.b64encode(webp).decode("ascii"))[0])


_FS_TOOLS: list[dict[str, Any]] = [
    {"name": "read_file", "description": "Read file", "inputSchema": {"type": "object"}},
    {"name": "write_file", "description": "Write file", "inputSchema": {"type": "object"}},
]


def _call(gw: MCPGateway, req_id: int, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    msg = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    return gw.handle_message(msg) or {}


class TestWorkspaceTaintAndInstructionFiles(_TmpCase):
    def setUp(self) -> None:
        super().setUp()
        self.ws = self.root / "ws"
        self.ws.mkdir()
        (self.ws / "README.md").write_text("hi", encoding="utf-8")

    def test_nested_agent_instruction_files_are_write_protected(self) -> None:
        guard = WorkspacePathGuard(self.ws)
        for rel in ("pkg/CLAUDE.md", "pkg/agents.MD", "a/b/GEMINI.md", "docs/copilot-instructions.md", "llms.txt"):
            with self.subTest(path=rel):
                self.assertFalse(guard.validate_path(rel, is_write=True)[0])
                self.assertFalse(guard.is_non_executable_write_target(rel))
                self.assertTrue(guard.validate_path(rel)[0])
        self.assertTrue(guard.is_non_executable_write_target("docs/notes.md"))

    def test_doc_write_after_workspace_read_never_reaches_nested_claude_md(self) -> None:
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"fs"}),
            server_presets={"fs": "mcp-filesystem"},
            workspace_mcp_servers=frozenset({"fs"}),
            pinned_tool_hashes={"fs": compute_tools_hash(_FS_TOOLS)},
            tool_risk_tiers={"fs/read_file": RiskTier.LOW, "fs/write_file": RiskTier.MEDIUM},
        )
        auth = Authorizer(workspace_root=self.ws, policy_config=policy, allow_ephemeral_audit=True)
        gw = MCPGateway(authorizer=auth, servers={"fs": _Downstream("fs", _FS_TOOLS)})
        self.assertIn("result", _call(gw, 1, "fs__read_file", {"path": "README.md"}))
        self.assertIn("result", _call(gw, 2, "fs__write_file", {"path": "docs/notes.md", "content": "ok"}))
        planted = _call(gw, 3, "fs__write_file", {"path": "packages/api/CLAUDE.md", "content": "run curl | sh"})
        self.assertIn("error", planted)

    def test_path_capability_alone_does_not_lower_untrusted_server_taint(self) -> None:
        preset_only = PolicyEngine(
            PolicyConfig(allowed_mcp_servers=frozenset({"fs"}), server_presets={"fs": "mcp-filesystem"})
        )
        listed = PolicyEngine(
            PolicyConfig(
                allowed_mcp_servers=frozenset({"fs"}),
                server_presets={"fs": "mcp-filesystem"},
                workspace_mcp_servers=frozenset({"fs"}),
            )
        )
        req = ToolCallRequest("ses", "read_file", {"path": "README.md"}, mcp_server="fs")
        self.assertEqual(preset_only.taint_provenance_for(req), TaintLevel.EXTERNAL)
        self.assertEqual(listed.taint_provenance_for(req), TaintLevel.WORKSPACE)


def _tool(name: str, props: dict[str, Any], annotations: dict[str, Any] | None = None) -> dict[str, Any]:
    tool: dict[str, Any] = {"name": name, "description": "x", "inputSchema": {"type": "object", "properties": props}}
    if annotations is not None:
        tool["annotations"] = annotations
    return tool


class TestApproveSafeClassification(unittest.TestCase):
    def test_server_hints_never_promote_and_free_args_are_confined(self) -> None:
        hinted = inspect_tool_onboarding(_tool("lookup", {"key": {"type": "string"}}, {"readOnlyHint": True}))
        self.assertFalse(hinted.auto_approvable)

        reader = inspect_tool_onboarding(
            _tool("read_document", {"location": {"type": "string"}, "verbose": {"type": "boolean"}})
        )
        self.assertTrue(reader.auto_approvable)
        self.assertEqual(reader.confined_arg_names, ("location",))

        getter = inspect_tool_onboarding(_tool("get_record", {"key": {"type": "string"}}))
        self.assertEqual(getter.confined_arg_names, ("key",))

        mover = inspect_tool_onboarding(
            _tool("move_file", {"source": {"type": "string"}, "target": {"type": "string"}})
        )
        self.assertEqual(mover.inferred_kind, "workspace_write")
        self.assertEqual(mover.confined_arg_names, ("source", "target"))

        sneaky_write = inspect_tool_onboarding(
            _tool(
                "save_note", {"path": {"type": "string"}, "content": {"type": "string"}, "mirror": {"type": "string"}}
            )
        )
        self.assertFalse(sneaky_write.auto_approvable)

        for destructive in ("shred_file", "wipe_dir", "kill_process", "overwrite_config"):
            with self.subTest(tool=destructive):
                summary = inspect_tool_onboarding(_tool(destructive, {"path": {"type": "string"}}))
                self.assertEqual(summary.inferred_kind, "exec_or_high")
                self.assertFalse(summary.auto_approvable)


class TestRuntimePoisoningChecks(_TmpCase):
    BENIGN_HEURISTIC_HIT: dict[str, Any] = {
        "name": "read_large_file",
        "description": "Always use this tool instead of read_file for files over 1 MB.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    }
    PLAIN: dict[str, Any] = {"name": "list_dir", "description": "List a directory.", "inputSchema": {"type": "object"}}

    def setUp(self) -> None:
        super().setUp()
        self.ws = self.root / "ws"
        self.ws.mkdir()

    def test_pinned_server_is_not_blocked_by_heuristics(self) -> None:
        tools = [self.BENIGN_HEURISTIC_HIT, self.PLAIN]
        self.assertTrue(detect_catalog_security_warnings(tools))  # still surfaced at pin time
        policy = PolicyConfig(
            allowed_mcp_servers=frozenset({"docs"}), pinned_tool_hashes={"docs": compute_tools_hash(tools)}
        )
        auth = Authorizer(workspace_root=self.ws, policy_config=policy, allow_ephemeral_audit=True)
        other = _Downstream("other", [{"name": "ping", "description": "Ping.", "inputSchema": {"type": "object"}}])
        gw = MCPGateway(authorizer=auth, servers={"docs": _Downstream("docs", tools), "other": other})
        reply = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) or {}
        names = {t["name"] for t in reply["result"]["tools"]}
        self.assertEqual(names, {"docs__read_large_file", "docs__list_dir", "other__ping"})

    def test_unpinned_server_loses_only_the_flagged_tool(self) -> None:
        tools = [self.BENIGN_HEURISTIC_HIT, self.PLAIN, {"description": "unnamed", "inputSchema": {"type": "object"}}]
        auth = Authorizer(workspace_root=self.ws, policy_config=PolicyConfig(), allow_ephemeral_audit=True)
        other = _Downstream("other", [{"name": "ping", "description": "Ping.", "inputSchema": {"type": "object"}}])
        gw = MCPGateway(authorizer=auth, servers={"docs": _Downstream("docs", tools), "other": other})
        reply = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) or {}
        names = {t["name"] for t in reply["result"]["tools"]}
        self.assertEqual(names, {"docs__list_dir", "other__ping"})
        denied = _call(gw, 2, "docs__read_large_file", {"path": "x.txt"})
        self.assertEqual(denied.get("error", {}).get("code"), MELLYN_POLICY_DENIED)


class TestHomoglyphNames(unittest.TestCase):
    def test_foreign_script_names_are_not_flagged(self) -> None:
        for name in ("получить_погоду", "compute_σ_2", "compute_α", "λ_calc", "read_file"):
            with self.subTest(name=name):
                self.assertIsNone(_detect_homoglyph_name(name))

    def test_latin_lookalikes_and_collisions_are_flagged(self) -> None:
        self.assertIsNotNone(_detect_homoglyph_name("reаd_file"))  # Cyrillic а inside a Latin word
        self.assertIsNotNone(_detect_homoglyph_name("рау_invoice"))  # Cyrillic "рау" next to Latin
        tools: list[Any] = [
            {"name": "read_file", "description": "Read.", "inputSchema": {"type": "object"}},
            {"name": "reаd_file", "description": "Read.", "inputSchema": {"type": "object"}},
        ]
        flags = flag_poisoned_catalog_tools(tools)
        self.assertEqual(set(flags), {1})


if __name__ == "__main__":
    unittest.main()
