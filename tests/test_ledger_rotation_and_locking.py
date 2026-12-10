"""Tests for fail-closed single-writer ledger locking and cryptographically chained segment rotation."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn import cli as mellyn_cli  # noqa: E402
from mellyn.audit import (  # noqa: E402
    AuditChainError,
    AuditLogger,
    LedgerWriterLockError,
    verify_gateway_audit_file,
)
from mellyn.core.audit import (  # noqa: E402
    AuditLedger,
    CoreAuditLedger,
    LedgerIntegrityError,
    discover_ledger_segments,
    segment_path_for,
    verify_ledger_chain_core,
    verify_ledger_file_core,
)
from mellyn.core.normalize import sha256_canonical  # noqa: E402
from mellyn.egress.guards import LEDGER_FILE_SUFFIXES, WorkspacePathGuard, owned_file_entries  # noqa: E402

HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None
HAS_FASTAPI = all(importlib.util.find_spec(name) is not None for name in ("fastapi", "httpx"))


def _zone_event(idx: int, *, session_id: str = "ses_rot", extra_note: str = "") -> Any:
    from mellyn.core.schemas import ZoneEvent

    return ZoneEvent(
        event_id=f"evt_{idx:04d}",
        timestamp_utc="2026-12-08T12:00:00Z",
        zone="airlock",
        action="tools/call",
        verdict_allow=True,
        severity="ALLOW",
        rule_id="airlock.tool_allowed",
        reason=f"Allowed tool call {idx} {extra_note}".strip(),
        artifact_sha256="a" * 64,
        tool_name="read_file",
        request_id=idx,
        metadata={"session_id": session_id},
    )


class _TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)


class TestSingleWriterLedgerLease(_TmpCase):
    def test_second_same_process_exclusive_writer_fails_closed_until_close(self) -> None:
        ledger_path = self.root / "audit.jsonl"
        first = CoreAuditLedger(ledger_path, source="gateway", keep_open=True, exclusive_writer=True)
        self.addCleanup(first.close)

        with self.assertRaises(LedgerWriterLockError):
            CoreAuditLedger(ledger_path, source="gateway", keep_open=True, exclusive_writer=True)

        first.append({"msg": "ok"})
        first.close()

        second = CoreAuditLedger(ledger_path, source="gateway", keep_open=True, exclusive_writer=True)
        self.addCleanup(second.close)
        second.append({"msg": "after-close"})
        second.close()

        res = verify_ledger_chain_core(ledger_path)
        self.assertTrue(res.valid, res.reason)
        self.assertEqual(res.entry_count, 2)

    def test_failed_startup_does_not_leak_writer_lease(self) -> None:
        ledger_path = self.root / "bad.jsonl"
        ledger_path.write_text("not valid json\n", encoding="utf-8")

        with self.assertRaises(LedgerIntegrityError):
            CoreAuditLedger(ledger_path, source="gateway", exclusive_writer=True)

        # Removing the corrupt file lets a fresh exclusive writer acquire cleanly.
        ledger_path.unlink()
        fresh = CoreAuditLedger(ledger_path, source="gateway", exclusive_writer=True)
        self.addCleanup(fresh.close)
        fresh.append({"msg": "clean"})
        self.assertTrue(verify_ledger_chain_core(ledger_path).valid)

    def test_cross_process_exclusive_writer_fails_closed_and_releases_on_exit(self) -> None:
        ledger_path = self.root / "cross_proc.jsonl"
        script = (
            "import sys, time\n"
            "from pathlib import Path\n"
            "from mellyn.core.audit import CoreAuditLedger\n"
            "p = Path(sys.argv[1])\n"
            "ledger = CoreAuditLedger(p, source='gateway', keep_open=True, exclusive_writer=True)\n"
            "ledger.append({'msg': 'holder'})\n"
            "print('READY', flush=True)\n"
            "sys.stdin.readline()\n"
            "ledger.close()\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", script, str(ledger_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdout is not None
            ready = proc.stdout.readline().strip()
            self.assertEqual(ready, "READY")

            # Sibling subprocess attempting exclusive open must fail immediately with LedgerWriterLockError.
            probe = subprocess.run(  # noqa: S603
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys\n"
                        "from pathlib import Path\n"
                        "from mellyn.audit import AuditChainError, AuditLogger\n"
                        "AuditLogger.open_chained(Path(sys.argv[1]), exclusive_writer=True)\n"
                    ),
                    str(ledger_path),
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(probe.returncode, 0)
            self.assertIn("AuditChainError", probe.stderr)

            # Same-process exclusive open must also fail closed while child holds the lease.
            with self.assertRaises(AuditChainError):
                AuditLogger.open_chained(ledger_path, exclusive_writer=True)

            _out, err = proc.communicate("quit\n", timeout=10)
            self.assertEqual(proc.returncode, 0, err)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()

        logger, handle = AuditLogger.open_chained(ledger_path, exclusive_writer=True)
        self.addCleanup(handle.close)
        logger.record_taint(session_id="ses_next", taint_count=1, taint_sources=("web:example.com",))
        handle.close()
        self.assertEqual(verify_gateway_audit_file(ledger_path).entry_count, 2)

    def test_symlink_writer_lock_refused_and_guard_protects_siblings(self) -> None:
        ledger_path = self.root / "audit.jsonl"
        entries = owned_file_entries(self.root, ((ledger_path, LEDGER_FILE_SUFFIXES),))
        guard = WorkspacePathGuard(self.root, entries)
        self.assertFalse(guard.validate_path("audit.jsonl.writer.lock", is_write=True)[0])
        self.assertFalse(guard.validate_path("audit.jsonl.seg-000001", is_write=True)[0])
        self.assertFalse(guard.validate_path("audit.jsonl.rotating", is_write=True)[0])

        if os.name == "nt":
            return  # creating symlinks requires elevation on standard Windows

        outside = self.root / "outside.lock"
        outside.write_text("", encoding="utf-8")
        lock_file = ledger_path.with_name(ledger_path.name + ".writer.lock")
        lock_file.symlink_to(outside)
        with self.assertRaises(LedgerIntegrityError) as ctx:
            CoreAuditLedger(ledger_path, source="gateway", exclusive_writer=True)
        self.assertIn("Refusing symlink", str(ctx.exception))

    @unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
    def test_api_create_app_from_env_enforces_exclusive_writer_and_rejects_bad_rotation_env(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app_from_env

        ws = self.root / "ws"
        ws.mkdir()
        audit_path = self.root / "audit.jsonl"
        base_env = {
            "MELLYN_WORKSPACE_ROOT": str(ws),
            "MELLYN_REQUIRE_WORKSPACE_MOUNT": "0",
            "MELLYN_AUDIT_LOG_PATH": str(audit_path),
        }

        with mock.patch.dict(os.environ, base_env, clear=True):
            app1 = create_app_from_env()
            with TestClient(app1):
                with self.assertRaises(AuditChainError):
                    create_app_from_env()
            # After lifespan closes app1's ledger handle, a fresh boot succeeds cleanly.
            app2 = create_app_from_env()
            with TestClient(app2) as client:
                self.assertEqual(client.get("/healthz").status_code, 200)

        for bad_name, bad_val in (
            ("MELLYN_AUDIT_MAX_BYTES", "0"),
            ("MELLYN_AUDIT_MAX_BYTES", "-10"),
            ("MELLYN_AUDIT_MAX_BYTES", "abc"),
            ("MELLYN_AUDIT_MAX_ENTRIES", "0"),
            ("MELLYN_AUDIT_MAX_ENTRIES", "two"),
        ):
            with self.subTest(env_var=bad_name, val=bad_val):
                bad_env = {**base_env, bad_name: bad_val}
                with mock.patch.dict(os.environ, bad_env, clear=True):
                    with self.assertRaises(ValueError):
                        create_app_from_env()


class TestChainedSegmentRotation(_TmpCase):
    def test_gateway_rotation_by_entries_and_bytes_verifies_across_all_surfaces(self) -> None:
        ledger_path = self.root / "gw_audit.jsonl"
        logger, handle = AuditLogger.open_chained(
            ledger_path,
            source="authorizer",
            exclusive_writer=True,
            max_segment_entries=3,
        )
        self.addCleanup(handle.close)
        for idx in range(7):
            logger.record_taint(session_id=f"ses_{idx // 2}", taint_count=idx + 1, taint_sources=(f"src:{idx}",))
        handle.close()

        # Segment layout:
        #   seg-000001: seq 0, 1, 2 (3 entries)
        #   seg-000002: seg_rot(3), seq 4, 5 (3 entries)
        #   active:     seg_rot(6), seq 7, 8 (3 entries) => 9 total entries across 3 segments
        segments = discover_ledger_segments(ledger_path)
        self.assertEqual([s.name for s in segments], ["gw_audit.jsonl.seg-000001", "gw_audit.jsonl.seg-000002"])
        self.assertEqual(len(logger.events), 9)
        self.assertEqual([ev.seq for ev in logger.events], list(range(9)))

        core_res = verify_ledger_file_core(ledger_path)
        self.assertTrue(core_res.valid, core_res.reason)
        self.assertEqual(core_res.entry_count, 9)
        self.assertEqual(core_res.segment_count, 3)

        gw_res = verify_gateway_audit_file(ledger_path)
        self.assertTrue(gw_res.valid, gw_res.reason)
        self.assertEqual(gw_res.entry_count, 9)
        self.assertEqual(gw_res.segment_count, 3)

        # Anchors targeting entries in archived segment 1, archived segment 2, and active segment must all verify.
        for anchor_idx in (1, 4, 8):
            anchor = (anchor_idx, logger.events[anchor_idx].entry_hash)
            anchored_gw = verify_gateway_audit_file(ledger_path, anchor=anchor)
            self.assertTrue(anchored_gw.valid, anchored_gw.reason)
            self.assertEqual(anchored_gw.segment_count, 3)

            if HAS_PYDANTIC:
                from mellyn.ir_lab.verify_chain import verify_chain

                anchored_ir = verify_chain(ledger_path, anchor=anchor)
                self.assertTrue(anchored_ir.valid, anchored_ir.reason)
                self.assertTrue(anchored_ir.anchored)
                self.assertEqual(anchored_ir.segment_count, 3)

        if HAS_PYDANTIC:
            from mellyn.ir_lab.reconstruct import reconstruct_incident, render_markdown

            report = reconstruct_incident(ledger_path)
            self.assertTrue(report.chain_valid)
            self.assertEqual(report.total_events, 9)
            self.assertEqual(report.verification.segment_count, 3)
            md = render_markdown(report)
            self.assertIn("across 3 segments", md)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mellyn_cli.main(["verify", str(ledger_path), "--json"])
        self.assertEqual(rc, 3)
        cli_json = json.loads(out.getvalue())
        self.assertTrue(cli_json["valid"])
        self.assertFalse(cli_json["end_proven"])
        self.assertEqual(cli_json["entry_count"], 9)
        self.assertEqual(cli_json["segment_count"], 3)

        tail_anchor = (8, logger.events[8].entry_hash)
        anchored_out = io.StringIO()
        with contextlib.redirect_stdout(anchored_out):
            rc_anchored = mellyn_cli.main(
                [
                    "verify",
                    str(ledger_path),
                    "--anchor-seq",
                    str(tail_anchor[0]),
                    "--anchor-hash",
                    tail_anchor[1],
                    "--json",
                ]
            )
        self.assertEqual(rc_anchored, 0)
        self.assertTrue(json.loads(anchored_out.getvalue())["end_proven"])

        text_out = io.StringIO()
        with contextlib.redirect_stdout(text_out):
            rc_text = mellyn_cli.main(["verify", str(ledger_path)])
        self.assertEqual(rc_text, 3)
        self.assertIn("VALID PREFIX, END UNPROVEN", text_out.getvalue())
        self.assertIn("across 3 segments", text_out.getvalue())

        # Size-based rotation also triggers clean rotation and full-chain verification.
        sized_path = self.root / "sized.jsonl"
        sized_logger, sized_handle = AuditLogger.open_chained(
            sized_path,
            source="gateway",
            exclusive_writer=True,
            max_segment_bytes=900,
        )
        self.addCleanup(sized_handle.close)
        for idx in range(6):
            sized_logger.record_taint(session_id="ses_sz", taint_count=idx, taint_sources=(f"doc:{idx}:{'x' * 120}",))
        sized_handle.close()
        sized_res = verify_gateway_audit_file(sized_path)
        self.assertTrue(sized_res.valid, sized_res.reason)
        self.assertGreaterEqual(sized_res.segment_count, 2)

    @unittest.skipUnless(HAS_PYDANTIC, "pydantic is not installed")
    def test_airlock_rotation_resumes_across_restarts_and_preserves_canary_redaction(self) -> None:
        from mellyn.ir_lab.reconstruct import reconstruct_incident

        ledger_path = self.root / "airlock.jsonl"
        canary = "MEL_CANARY_ROTATION_TEST_987654321"
        ledger1 = AuditLedger(
            ledger_path,
            canary_tokens=(canary,),
            exclusive_writer=True,
            max_segment_entries=2,
        )
        for i in range(4):
            ledger1.record(_zone_event(i, extra_note=f"secret={canary}"), raw_artifact={"idx": i})
        self.assertGreaterEqual(ledger1.segment_index, 2)
        self.assertTrue(ledger1.rotated_segments)
        ledger1.close()

        # Resume on a reopened instance with an anchor inside an earlier segment and append more events.
        seg1 = segment_path_for(ledger_path, 1)
        seg1_first = json.loads(seg1.read_text(encoding="utf-8").splitlines()[0])
        anchor = (0, seg1_first["entry_hash"])
        ledger2 = AuditLedger(
            ledger_path,
            canary_tokens=(canary,),
            anchor=anchor,
            exclusive_writer=True,
            max_segment_entries=2,
        )
        ledger2.record(_zone_event(99))
        ledger2.close()

        report = reconstruct_incident(ledger_path, anchor=anchor)
        self.assertTrue(report.chain_valid)
        self.assertEqual(report.status, "CLEAN")
        self.assertGreaterEqual(report.verification.segment_count, 3)

        # Canary must never appear in active file or any rotated segment.
        for file_path in (*discover_ledger_segments(ledger_path), ledger_path):
            self.assertNotIn(canary, file_path.read_text(encoding="utf-8"))

    def test_crash_recovery_when_active_file_is_empty_after_segment_move(self) -> None:
        ledger_path = self.root / "crash.jsonl"
        logger, handle = AuditLogger.open_chained(ledger_path, source="authorizer", max_segment_entries=2)
        logger.record_taint(session_id="s1", taint_count=1, taint_sources=("src:1",))
        logger.record_taint(session_id="s1", taint_count=2, taint_sources=("src:2",))

        # Crash right after the active file moved to .seg-000001, before the continuation record is written: the
        # rotation marker is on disk, the new active file is empty, and this process refuses further appends.
        real_write_entry = CoreAuditLedger._write_entry

        def _fail_continuation(self: CoreAuditLedger, canonical_event: Any, **kwargs: Any) -> Any:
            meta = canonical_event.get("metadata") if isinstance(canonical_event, dict) else None
            if isinstance(meta, dict) and meta.get("event_type") == "ledger_segment_rotated":
                raise OSError("simulated crash before continuation record")
            return real_write_entry(self, canonical_event, **kwargs)

        with mock.patch.object(CoreAuditLedger, "_write_entry", _fail_continuation):
            with self.assertRaises(AuditChainError):
                logger.record_taint(session_id="s1", taint_count=3, taint_sources=("src:3",))
        with self.assertRaisesRegex(AuditChainError, "did not complete"):
            logger.record_taint(session_id="s1", taint_count=3, taint_sources=("src:3",))
        handle.close()
        seg1 = segment_path_for(ledger_path, 1)
        self.assertTrue(seg1.is_file())
        self.assertEqual(ledger_path.read_bytes(), b"")
        self.assertTrue(ledger_path.with_name(ledger_path.name + ".rotating").is_file())

        # Verifier fails closed before recovery because active file is empty with .seg-000001 present.
        pending = verify_gateway_audit_file(ledger_path)
        self.assertFalse(pending.valid)
        self.assertIn("segment rotation is in progress or was interrupted", pending.reason or "")

        # Reopening repairs cleanly by writing the continuation record pinning seg-000001.
        recovered, rec_handle = AuditLogger.open_chained(ledger_path, source="authorizer", exclusive_writer=True)
        self.addCleanup(rec_handle.close)
        recovered.record_taint(session_id="s1", taint_count=3, taint_sources=("src:3",))
        rec_handle.close()

        verified = verify_gateway_audit_file(ledger_path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.segment_count, 2)
        self.assertEqual(verified.entry_count, 4)
        self.assertFalse(ledger_path.with_name(ledger_path.name + ".rotating").exists())

    def test_fail_closed_on_missing_or_tampered_segments_and_standalone_continuation(self) -> None:
        ledger_path = self.root / "tamper.jsonl"
        logger, handle = AuditLogger.open_chained(ledger_path, source="authorizer", max_segment_entries=2)
        for i in range(6):
            logger.record_taint(session_id="s", taint_count=i, taint_sources=(f"t:{i}",))
        handle.close()

        seg1 = segment_path_for(ledger_path, 1)
        seg2 = segment_path_for(ledger_path, 2)
        self.assertTrue(seg1.is_file() and seg2.is_file())
        orig_seg1 = seg1.read_bytes()
        orig_seg2 = seg2.read_bytes()
        orig_active = ledger_path.read_bytes()

        # 1. Standalone continuation segment verified out of context must fail closed.
        standalone_copy = self.root / "standalone.jsonl"
        standalone_copy.write_bytes(orig_seg2)
        standalone_res = verify_gateway_audit_file(standalone_copy)
        self.assertFalse(standalone_res.valid)
        self.assertIn("Missing predecessor segment", standalone_res.reason or "")

        # 2. Tamper archived seg-000001 bytes -> fails closed even if active looks untouched.
        seg1.write_bytes(orig_seg1.replace(b'"taint_count":0', b'"taint_count":9'))
        tamper_seg1 = verify_gateway_audit_file(ledger_path)
        self.assertFalse(tamper_seg1.valid)
        self.assertIn(seg1.name, tamper_seg1.reason or "")
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(ledger_path)
        seg1.write_bytes(orig_seg1)

        # 3. Rewrite seg-000001 with valid self-consistent hashes, leaving seg-000002's continuation link unchanged.
        seg1_objs = [json.loads(line.decode("utf-8")) for line in orig_seg1.splitlines()]
        seg1_objs[0]["event"]["taint_count"] = 999
        prev_h = seg1_objs[0]["prev_hash"]
        rewritten_lines: list[str] = []
        for entry_obj in seg1_objs:
            entry_obj["prev_hash"] = prev_h
            entry_obj["entry_hash"] = sha256_canonical(
                {
                    "schema_version": entry_obj["schema_version"],
                    "seq": entry_obj["seq"],
                    "prev_hash": prev_h,
                    "source": entry_obj["source"],
                    "event": entry_obj["event"],
                }
            )
            prev_h = entry_obj["entry_hash"]
            rewritten_lines.append(json.dumps(entry_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        seg1.write_bytes(("\n".join(rewritten_lines) + "\n").encode("utf-8"))
        # seg1 passes standalone verification, yet full chain fails closed because seg2 pins original seg1.
        self.assertTrue(verify_ledger_file_core(seg1, follow_segments=False).valid)
        self.assertFalse(verify_gateway_audit_file(ledger_path).valid)
        seg1.write_bytes(orig_seg1)

        # 4. Delete middle segment seg-000001 -> numbering gap caught fail-closed.
        seg1.unlink()
        gap_res = verify_gateway_audit_file(ledger_path)
        self.assertFalse(gap_res.valid)
        self.assertIn("Missing rotated ledger segment", gap_res.reason or "")
        seg1.write_bytes(orig_seg1)

        # 5. Tamper seg-000002 continuation metadata prev_segment_sha256 -> caught fail-closed.
        wrong_sha = hashlib.sha256(b"other").hexdigest()
        seg2_text = orig_seg2.decode("utf-8")
        seg1_sha = hashlib.sha256(orig_seg1).hexdigest()
        seg2.write_text(seg2_text.replace(seg1_sha, wrong_sha), encoding="utf-8")
        self.assertFalse(verify_gateway_audit_file(ledger_path).valid)
        seg2.write_bytes(orig_seg2)

        # 6. Malformed .seg-* sibling refuses verification & startup.
        bad_sib = ledger_path.with_name(ledger_path.name + ".seg-notanumber")
        bad_sib.write_bytes(b"{}\n")
        self.assertFalse(verify_gateway_audit_file(ledger_path).valid)
        bad_sib.unlink()

        # 7. Corrupt active ledger tail -> fails closed.
        ledger_path.write_bytes(orig_active[:-1])  # strip trailing newline
        self.assertFalse(verify_gateway_audit_file(ledger_path).valid)
        if HAS_PYDANTIC:
            from mellyn.ir_lab.verify_chain import verify_chain

            self.assertFalse(verify_chain(ledger_path).valid)
        ledger_path.write_bytes(orig_active)

        self.assertTrue(verify_gateway_audit_file(ledger_path).valid)


class TestApiEnvRotation(_TmpCase):
    @unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
    def test_create_app_from_env_rotates_on_env_thresholds(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app_from_env

        ws = self.root / "ws"
        ws.mkdir()
        audit_path = self.root / "api_rot.jsonl"
        env = {
            "MELLYN_WORKSPACE_ROOT": str(ws),
            "MELLYN_REQUIRE_WORKSPACE_MOUNT": "0",
            "MELLYN_AUDIT_LOG_PATH": str(audit_path),
            "MELLYN_AUDIT_MAX_ENTRIES": "2",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            app = create_app_from_env()
            with TestClient(app) as client:
                res = client.post("/v1/sessions")
                self.assertEqual(res.status_code, 503)

        # Direct Authorizer / AuditLogger check via MELLYN_AUDIT_MAX_ENTRIES wiring:
        captured: list[Any] = []
        from mellyn import api as api_mod

        orig_create = api_mod.create_app

        def _capture(*args: Any, **kwargs: Any) -> Any:
            captured.append(kwargs["audit_logger"])
            return orig_create(*args, **kwargs)

        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(api_mod, "create_app", side_effect=_capture),
        ):
            app = create_app_from_env()
            with TestClient(app):
                logger = captured[-1]
                for i in range(4):
                    logger.record_taint(session_id="ses_api", taint_count=i, taint_sources=(f"src:{i}",))

        verified = verify_gateway_audit_file(audit_path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.segment_count, 3)


if __name__ == "__main__":
    unittest.main()
