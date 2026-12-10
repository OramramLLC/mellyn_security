"""Tests for M-1 (end-proof semantics, HMAC-SHA256 signing, lifecycle seals, monotonic checkpoints)
and L-1 (durable-by-default audit logging, healthz/metrics durability signals).
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import secrets
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from typing import TYPE_CHECKING
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn.audit import AuditChainError, AuditLogger, verify_gateway_audit_file  # noqa: E402
from mellyn.authorizer import Authorizer  # noqa: E402
from mellyn.cli import main as cli_main  # noqa: E402
from mellyn.core.audit import AuditLedger, CoreAuditLedger  # noqa: E402
from mellyn.core.audit_signing import (  # noqa: E402
    ALLOW_EPHEMERAL_AUDIT_ENV,
    AUDIT_CHECKPOINT_PATH_ENV,
    AUDIT_HMAC_KEY_ENV,
    AUDIT_HMAC_KEY_FILE_ENV,
    AUDIT_SEAL_ON_CLOSE_ENV,
    FileCheckpointStore,
    HmacSha256Signer,
    build_checkpoint,
    load_hmac_signer_from_env,
)
from mellyn.core.audit_storage import EMPTY_JSON_OBJECT_SHA256, LedgerIntegrityError  # noqa: E402
from mellyn.core.audit_verify import verify_ledger_file_core  # noqa: E402

if TYPE_CHECKING:
    from mellyn.core.schemas import ZoneEvent

HAS_FASTAPI = all(importlib.util.find_spec(mod) is not None for mod in ("fastapi", "httpx"))
HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None or os.environ.get("MELLYN_REQUIRE_API_TESTS") == "1"


def _make_zone_event(idx: int) -> ZoneEvent:
    from mellyn.core.schemas import ZoneEvent

    return ZoneEvent(
        event_id=f"evt_{idx}",
        timestamp_utc="2026-12-10T12:00:00Z",
        zone="airlock",
        action="tools/call",
        verdict_allow=True,
        severity="INFO",
        rule_id="airlock.allow",
        reason=f"Allowed tool call {idx}.",
        artifact_sha256=EMPTY_JSON_OBJECT_SHA256,
        tool_name="read_file",
        request_id=idx,
        metadata={"session_id": "ses_airlock"},
    )


class _TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class TestAuditEndProofAndHmac(_TmpCase):
    def test_unanchored_unsigned_ledger_returns_exit_3_and_allow_prefix_returns_0(self) -> None:
        gw_path = self.root / "gw.jsonl"
        logger, handle = AuditLogger.open_chained(gw_path)
        try:
            logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
            logger.record_taint(session_id="ses_1", taint_count=2, taint_sources=("web:2",))
        finally:
            handle.close()

        res = verify_gateway_audit_file(gw_path)
        self.assertTrue(res.valid)
        self.assertFalse(res.end_proven)
        self.assertEqual(res.end_proof, "prefix_only")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["verify", str(gw_path)])
        self.assertEqual(rc, 3)
        self.assertIn("VALID PREFIX, END UNPROVEN", out.getvalue())

        allow_out = io.StringIO()
        with contextlib.redirect_stdout(allow_out):
            rc_allow = cli_main(["verify", str(gw_path), "--allow-prefix", "--json"])
        self.assertEqual(rc_allow, 0)
        parsed = json.loads(allow_out.getvalue())
        self.assertTrue(parsed["valid"])
        self.assertFalse(parsed["end_proven"])
        self.assertEqual(parsed["end_proof"], "prefix_only")

    def test_unsigned_seal_never_proves_end(self) -> None:
        gw_path = self.root / "unsigned_sealed.jsonl"
        logger, handle = AuditLogger.open_chained(gw_path, seal_on_close=True)
        logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        handle.close()

        res = verify_gateway_audit_file(gw_path)
        self.assertTrue(res.valid)
        self.assertTrue(res.sealed)
        self.assertFalse(res.signature_verified)
        self.assertFalse(res.end_proven)
        self.assertEqual(res.end_proof, "prefix_only")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["verify", str(gw_path)]), 3)

    def test_signed_sealed_ledger_rejects_forgery_but_seal_does_not_prove_end(self) -> None:
        key_bytes = b"k" * 40
        signer = HmacSha256Signer(key_bytes)
        key_file = self.root / "audit.key"
        key_file.write_bytes(key_bytes + b"\n")

        gw_path = self.root / "signed_gw.jsonl"
        logger, handle = AuditLogger.open_chained(gw_path, signer=signer, seal_on_close=True)
        logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        logger.record_taint(session_id="ses_1", taint_count=2, taint_sources=("web:2",))
        handle.close()

        # Matching key verifies every signature, but a trailing seal alone is not an end proof (exit 3)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["verify", str(gw_path), "--hmac-key-file", str(key_file), "--json"])
        self.assertEqual(rc, 3)
        report = json.loads(out.getvalue())
        self.assertTrue(report["valid"])
        self.assertFalse(report["end_proven"])
        self.assertEqual(report["end_proof"], "prefix_only")
        self.assertTrue(report["signed"])
        self.assertTrue(report["signature_verified"])
        self.assertTrue(report["sealed"])
        self.assertEqual(report["key_id"], signer.key_id)

        # Missing key on signed ledger fails closed (exit 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli_main(["verify", str(gw_path)]), 2)

        # Wrong key fails closed (exit 2)
        wrong_key_file = self.root / "wrong.key"
        wrong_key_file.write_bytes(b"w" * 40)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli_main(["verify", str(gw_path), "--hmac-key-file", str(wrong_key_file)]), 2)

        # Deleting the trailing shutdown seal leaves a valid prefix with unproven end (exit 3)
        raw_lines = gw_path.read_bytes().splitlines(keepends=True)
        trunc_path = self.root / "trunc_signed.jsonl"
        trunc_path.write_bytes(b"".join(raw_lines[:2]))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["verify", str(trunc_path), "--hmac-key-file", str(key_file)]), 3)

        # Rewriting the entire ledger from genesis without the key fails closed (exit 2)
        forged_path = self.root / "forged.jsonl"
        forged_logger, forged_handle = AuditLogger.open_chained(forged_path, seal_on_close=True)
        forged_logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        forged_handle.close()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                cli_main(["verify", str(forged_path), "--hmac-key-file", str(key_file), "--require-signed"]),
                2,
            )

        # Stripping sig from one entry (mixed signed/unsigned) fails closed (exit 2)
        mixed_obj = json.loads(raw_lines[1].decode("utf-8"))
        mixed_obj.pop("sig")
        mixed_path = self.root / "mixed.jsonl"
        mixed_path.write_bytes(
            raw_lines[0]
            + json.dumps(mixed_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            + b"\n"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli_main(["verify", str(mixed_path), "--hmac-key-file", str(key_file)]), 2)

    def test_hmac_key_validation_and_env_file_exclusivity(self) -> None:
        with self.assertRaises(ValueError):
            HmacSha256Signer(b"short-key")

        key_file = self.root / "k.key"
        key_file.write_bytes(b"a" * 32)
        with mock.patch.dict(
            os.environ,
            {AUDIT_HMAC_KEY_ENV: "b" * 32, AUDIT_HMAC_KEY_FILE_ENV: str(key_file)},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_hmac_signer_from_env()

        with mock.patch.dict(os.environ, {AUDIT_HMAC_KEY_FILE_ENV: str(key_file)}, clear=True):
            loaded = load_hmac_signer_from_env()
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.key_id, HmacSha256Signer(b"a" * 32).key_id)

        # --hmac-key-env works on CLI verify without exposing raw secret on argv
        gw_path = self.root / "env_signed.jsonl"
        signer = HmacSha256Signer(b"c" * 32)
        logger, handle = AuditLogger.open_chained(gw_path, signer=signer, seal_on_close=True)
        logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        handle.close()
        with mock.patch.dict(os.environ, {"MY_AUDIT_KEY": "c" * 32}, clear=True):
            with contextlib.redirect_stdout(io.StringIO()):
                # No checkpoint/anchor, so the end is unproven (exit 3); a wrong key would fail closed (exit 2).
                self.assertEqual(cli_main(["verify", str(gw_path), "--hmac-key-env", "MY_AUDIT_KEY"]), 3)

    def test_recovery_seal_appended_when_reopening_unsealed_ledger(self) -> None:
        signer = HmacSha256Signer(b"r" * 32)
        gw_path = self.root / "unsealed.jsonl"
        logger, handle = AuditLogger.open_chained(gw_path, signer=signer, seal_on_close=False)
        logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        handle.close()

        # Reopen with record_recovery=True and seal_on_close=True
        logger2, handle2 = AuditLogger.open_chained(
            gw_path,
            signer=signer,
            seal_on_close=True,
            record_recovery=True,
        )
        handle2.close()

        lines = [json.loads(line) for line in gw_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[1]["event"]["metadata"]["event_type"], "ledger_recovery")
        self.assertTrue(lines[1]["event"]["metadata"]["prior_end_unsealed"])
        self.assertEqual(lines[2]["event"]["metadata"]["event_type"], "ledger_sealed")

        res = verify_gateway_audit_file(gw_path, verifier=signer, require_signed=True)
        self.assertTrue(res.valid, res.reason)
        self.assertTrue(res.sealed)
        self.assertFalse(res.end_proven)
        self.assertEqual(res.end_proof, "prefix_only")

    def test_rollback_to_earlier_signed_seal_is_not_reported_as_proven_end(self) -> None:
        """Truncating back to an earlier session's signed seal must not verify as a proven end (exit 0)."""
        key_bytes = b"s" * 40
        signer = HmacSha256Signer(key_bytes)
        key_file = self.root / "rollback.key"
        key_file.write_bytes(key_bytes)

        gw_path = self.root / "rollback.jsonl"
        logger, handle = AuditLogger.open_chained(gw_path, signer=signer, seal_on_close=True)
        logger.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        logger.record_taint(session_id="ses_1", taint_count=2, taint_sources=("web:2",))
        handle.close()
        session1_lines = len(gw_path.read_bytes().splitlines())

        logger2, handle2 = AuditLogger.open_chained(gw_path, signer=signer, seal_on_close=True)
        for n in range(5):
            logger2.record_taint(session_id="ses_2", taint_count=n + 1, taint_sources=(f"web:{n}",))
        handle2.close()

        raw_lines = gw_path.read_bytes().splitlines(keepends=True)
        self.assertGreater(len(raw_lines), session1_lines)
        rolled_back = self.root / "rolled_back.jsonl"
        rolled_back.write_bytes(b"".join(raw_lines[:session1_lines]))

        res = verify_gateway_audit_file(rolled_back, verifier=signer, require_signed=True)
        self.assertTrue(res.valid, res.reason)
        self.assertTrue(res.sealed)
        self.assertFalse(res.end_proven)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["verify", str(rolled_back), "--hmac-key-file", str(key_file)])
        self.assertEqual(rc, 3)
        self.assertIn("END UNPROVEN", out.getvalue())

    def test_malformed_seal_metadata_fails_closed(self) -> None:
        signer = HmacSha256Signer(b"m" * 32)
        bad_path = self.root / "bad_seal.jsonl"
        core = CoreAuditLedger(bad_path, source="gateway", signer=signer)
        core.append(
            {
                "audit_id": "aud_fake_seal",
                "timestamp": "2026-12-10T12:00:00Z",
                "session_id": "system",
                "tool_name": "audit/ledger",
                "mcp_server": None,
                "decision": "ledger_sealed",
                "risk_tier": "low",
                "tainted": False,
                "taint_sources": [],
                "args_sha256": EMPTY_JSON_OBJECT_SHA256,
                "reasons": ["forged"],
                "policy_id": "audit.seal",
                "grant_id": None,
                "event_type": "ledger_sealed",
                "taint_count": 0,
                "enforcement_mode": "enforce",
                "metadata": {"event_type": "ledger_sealed", "sealed_entry_count": 99},
            }
        )
        core.close()
        res = verify_ledger_file_core(bad_path, verifier=signer)
        self.assertFalse(res.valid)
        self.assertIn("ledger_sealed", res.reason or "")


class TestMonotonicCheckpointsAndAirlock(_TmpCase):
    def test_checkpoint_prevents_tail_truncation_and_rollback_to_earlier_seal(self) -> None:
        signer = HmacSha256Signer(b"p" * 36)
        ledger_path = self.root / "logs" / "audit.jsonl"
        cp_path = self.root / "state" / "audit.checkpoint.json"
        cp_store = FileCheckpointStore(cp_path)

        # Session 1 writes 2 entries and seals (seq=0, 1, 2)
        logger1, handle1 = AuditLogger.open_chained(
            ledger_path,
            signer=signer,
            checkpoint_store=cp_store,
            seal_on_close=True,
        )
        logger1.record_taint(session_id="ses_1", taint_count=1, taint_sources=("web:1",))
        logger1.record_taint(session_id="ses_1", taint_count=2, taint_sources=("web:2",))
        handle1.close()
        snap_after_s1 = ledger_path.read_bytes()

        # Session 2 writes 1 more entry and seals (seq=3, 4) -> checkpoint advances to seq=4
        logger2, handle2 = AuditLogger.open_chained(
            ledger_path,
            signer=signer,
            checkpoint_store=cp_store,
            seal_on_close=True,
        )
        logger2.record_taint(session_id="ses_2", taint_count=1, taint_sources=("web:3",))
        handle2.close()

        # Verification against checkpoint passes (exit 0, end_proof="checkpoint")
        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, {AUDIT_HMAC_KEY_ENV: "p" * 36}, clear=True),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_main(["verify", str(ledger_path), "--checkpoint", str(cp_path), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue())
        self.assertTrue(parsed["end_proven"])
        self.assertEqual(parsed["end_proof"], "checkpoint")
        self.assertTrue(parsed["checkpointed"])

        # Rollback ledger back to Session 1's valid signed seal!
        # Even though Session 1's file is self-consistent and validly signed, the checkpoint catches the rollback.
        ledger_path.write_bytes(snap_after_s1)
        with (
            mock.patch.dict(os.environ, {AUDIT_HMAC_KEY_ENV: "p" * 36}, clear=True),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(cli_main(["verify", str(ledger_path), "--checkpoint", str(cp_path)]), 2)

        # Reopening the rolled-back ledger with checkpoint_store ALSO fails closed
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(ledger_path, signer=signer, checkpoint_store=cp_store)

    def test_checkpoint_store_refuses_monotonic_regression_and_protects_owned_file(self) -> None:
        signer = HmacSha256Signer(b"q" * 32)
        cp_path = self.root / "ws" / "audit.checkpoint.json"
        ws = self.root / "ws"
        ws.mkdir()
        cp_store = FileCheckpointStore(cp_path)

        cp_high = build_checkpoint(
            seq=5,
            entry_hash="a" * 64,
            entry_count=6,
            segment_count=1,
            sealed=False,
            updated_at_utc="2026-12-10T12:00:00Z",
            signer=signer,
        )
        cp_store.save(cp_high)

        cp_low = build_checkpoint(
            seq=3,
            entry_hash="b" * 64,
            entry_count=4,
            segment_count=1,
            sealed=False,
            updated_at_utc="2026-12-10T12:01:00Z",
            signer=signer,
        )
        with self.assertRaises(LedgerIntegrityError):
            cp_store.save(cp_low)

        # Checkpoint inside workspace is protected by Authorizer.path_guard
        fresh_cp_store = FileCheckpointStore(ws / "fresh.checkpoint.json")
        logger, handle = AuditLogger.open_chained(
            ws / "audit.jsonl",
            signer=signer,
            checkpoint_store=fresh_cp_store,
        )
        self.addCleanup(handle.close)
        auth = Authorizer(workspace_root=ws, audit_logger=logger)
        self.assertFalse(auth.path_guard.validate_path("fresh.checkpoint.json", is_write=True)[0])

    @unittest.skipUnless(HAS_PYDANTIC, "pydantic is required for Airlock and IR lab")
    def test_airlock_signed_sealed_checkpoint_and_mellyn_ir_end_proof(self) -> None:
        from mellyn.ir_lab.reconstruct import main as ir_main

        signer = HmacSha256Signer(b"z" * 32)
        ledger_path = self.root / "airlock.jsonl"
        cp_path = self.root / "airlock.cp.json"
        cp_store = FileCheckpointStore(cp_path)

        ledger = AuditLedger(
            ledger_path,
            signer=signer,
            checkpoint_store=cp_store,
            seal_on_close=True,
        )
        ledger.record(_make_zone_event(1))
        ledger.record(_make_zone_event(2))
        ledger.close()

        key_file = self.root / "airlock.key"
        key_file.write_bytes(b"z" * 32)

        ir_out = io.StringIO()
        with contextlib.redirect_stdout(ir_out):
            rc = ir_main(
                [
                    str(ledger_path),
                    "--checkpoint",
                    str(cp_path),
                    "--hmac-key-file",
                    str(key_file),
                    "--require-signed",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        report = json.loads(ir_out.getvalue())
        self.assertTrue(report["chain_valid"])
        self.assertTrue(report["verification"]["end_proven"])
        self.assertEqual(report["verification"]["end_proof"], "checkpoint")
        self.assertTrue(report["verification"]["signature_verified"])
        self.assertTrue(report["verification"]["sealed"])

        # Truncate tail of airlock.jsonl -> mellyn-ir fails closed (exit 2) against checkpoint
        lines = ledger_path.read_bytes().splitlines(keepends=True)
        ledger_path.write_bytes(b"".join(lines[:2]))
        with contextlib.redirect_stdout(io.StringIO()):
            rc_trunc = ir_main(
                [
                    str(ledger_path),
                    "--checkpoint",
                    str(cp_path),
                    "--hmac-key-file",
                    str(key_file),
                ]
            )
        self.assertEqual(rc_trunc, 2)

    def test_segmented_rotation_with_hmac_and_checkpoint_verifies(self) -> None:
        signer = HmacSha256Signer(b"s" * 32)
        ledger_path = self.root / "seg_signed.jsonl"
        cp_path = self.root / "seg_signed.cp.json"
        cp_store = FileCheckpointStore(cp_path)

        logger, handle = AuditLogger.open_chained(
            ledger_path,
            max_segment_entries=3,
            signer=signer,
            checkpoint_store=cp_store,
            seal_on_close=True,
        )
        for idx in range(5):
            logger.record_taint(session_id="ses_1", taint_count=idx + 1, taint_sources=(f"src:{idx}",))
        handle.close()

        cp = cp_store.load()
        self.assertIsNotNone(cp)
        assert cp is not None
        self.assertTrue(cp.sealed)

        res = verify_gateway_audit_file(ledger_path, verifier=signer, checkpoint=cp, require_signed=True)
        self.assertTrue(res.valid, res.reason)
        self.assertGreaterEqual(res.segment_count, 2)
        self.assertTrue(res.end_proven)
        self.assertEqual(res.end_proof, "checkpoint")
        self.assertTrue(res.sealed)


class TestDurableAuditDefaults(_TmpCase):
    def test_authorizer_warns_without_audit_logger_unless_acknowledged(self) -> None:
        ws = self.root / "ws"
        ws.mkdir()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            auth = Authorizer(workspace_root=ws)
        self.assertFalse(auth.durable_audit)
        self.assertTrue(any("durable audit_logger" in str(w.message) for w in caught))

        with warnings.catch_warnings(record=True) as ack_caught:
            warnings.simplefilter("always")
            auth_ack = Authorizer(workspace_root=ws, allow_ephemeral_audit=True)
        self.assertFalse(auth_ack.durable_audit)
        self.assertFalse(any("durable audit_logger" in str(w.message) for w in ack_caught))

    @unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
    def test_api_from_env_requires_audit_path_unless_explicitly_ephemeral(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app_from_env
        from mellyn.credentials import key_digest

        ws = self.root / "ws"
        ws.mkdir()
        pepper = secrets.token_urlsafe(32)
        agent_key = secrets.token_urlsafe(32)
        approver_key = secrets.token_urlsafe(32)
        base_env = {
            "MELLYN_WORKSPACE_ROOT": str(ws),
            "MELLYN_REQUIRE_WORKSPACE_MOUNT": "0",
            "MELLYN_API_KEY_PEPPER": pepper,
            "MELLYN_AGENT_KEY_DIGEST": key_digest(agent_key, pepper),
            "MELLYN_APPROVER_KEY_DIGEST": key_digest(approver_key, pepper),
        }

        # Unset MELLYN_AUDIT_LOG_PATH without opt-in fails closed
        with mock.patch.dict(os.environ, base_env, clear=True):
            with self.assertRaises(AuditChainError):
                create_app_from_env()

        # Explicit ephemeral acknowledgement starts with stderr warning and reports durable_audit=False
        eph_env = {**base_env, ALLOW_EPHEMERAL_AUDIT_ENV: "1"}
        err = io.StringIO()
        with mock.patch.dict(os.environ, eph_env, clear=True), contextlib.redirect_stderr(err):
            app_eph = create_app_from_env()
            with TestClient(app_eph) as client:
                hz = client.get("/healthz")
                self.assertEqual(hz.status_code, 200)
                self.assertEqual(hz.json(), {"status": "ok", "durable_audit": False})
                m = client.get("/v1/metrics", headers={"X-Mellyn-API-Key": approver_key}).json()
                self.assertFalse(m["gauges"]["durable_audit"])
                self.assertFalse(m["gauges"]["audit_signed"])
                self.assertFalse(m["gauges"]["audit_checkpointed"])
        self.assertIn("MELLYN_ALLOW_EPHEMERAL_AUDIT=1", err.getvalue())

        # Durable + signed + checkpointed API reports durable_audit=True and seals on shutdown
        audit_path = self.root / "logs" / "api.jsonl"
        cp_path = self.root / "state" / "api.cp.json"
        dur_env = {
            **base_env,
            "MELLYN_AUDIT_LOG_PATH": str(audit_path),
            AUDIT_CHECKPOINT_PATH_ENV: str(cp_path),
            AUDIT_HMAC_KEY_ENV: "x" * 40,
            AUDIT_SEAL_ON_CLOSE_ENV: "1",
        }
        with mock.patch.dict(os.environ, dur_env, clear=True):
            app_dur = create_app_from_env()
            with TestClient(app_dur) as client:
                hz = client.get("/healthz")
                self.assertEqual(hz.status_code, 200)
                self.assertEqual(hz.json(), {"status": "ok", "durable_audit": True})
                sid = client.post("/v1/sessions", headers={"X-Mellyn-API-Key": agent_key}).json()["session_id"]
                self.assertEqual(
                    client.post(
                        "/v1/agent/authorize",
                        headers={"X-Mellyn-API-Key": agent_key},
                        json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                    ).status_code,
                    200,
                )
                m = client.get("/v1/metrics", headers={"X-Mellyn-API-Key": approver_key}).json()
                self.assertTrue(m["gauges"]["durable_audit"])
                self.assertTrue(m["gauges"]["audit_signed"])
                self.assertTrue(m["gauges"]["audit_checkpointed"])
                prom = client.get("/v1/metrics?format=prometheus", headers={"X-Mellyn-API-Key": approver_key}).text
                self.assertIn("mellyn_audit_durable 1", prom)
                self.assertIn("mellyn_audit_signed 1", prom)
                self.assertIn("mellyn_audit_checkpointed 1", prom)

            # After lifespan shutdown, ledger is sealed and verifies end-to-end against checkpoint + key
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["verify", str(audit_path), "--checkpoint", str(cp_path), "--json"])
            self.assertEqual(rc, 0)
            rep = json.loads(out.getvalue())
            self.assertTrue(rep["end_proven"])
            self.assertEqual(rep["end_proof"], "checkpoint")
            self.assertTrue(rep["sealed"])
            self.assertTrue(rep["signature_verified"])


if __name__ == "__main__":
    unittest.main()
