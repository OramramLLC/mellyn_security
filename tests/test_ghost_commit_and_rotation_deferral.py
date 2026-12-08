"""
Regression tests for two audit findings on PRs #79-#81.

1. `_SerializedAuthorizerExecutor`: a job the worker started before its deadline must never be reported to the
   caller as a fail-closed 503 (its mutation commits regardless; a retried `POST /grants` would duplicate a grant).
2. Ledger segment rotation must not fail every append while another handle holds the active file open (Windows),
   and a grant spent on a decision that could not be audited must be given back.
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn import (  # noqa: E402
    Authorizer,
    Decision,
    InMemoryStateStore,
    SqliteStateStore,
    ToolCallRequest,
)
from mellyn.audit import AuditChainError, AuditLogger, verify_gateway_audit_file  # noqa: E402
from mellyn.core import audit as core_audit  # noqa: E402
from mellyn.core import audit_storage  # noqa: E402
from mellyn.core.audit import LedgerIntegrityError, LedgerRotationBusyError, segment_path_for  # noqa: E402

HAS_FASTAPI = all(importlib.util.find_spec(name) is not None for name in ("fastapi", "httpx"))


@unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
class TestExecutorNeverReportsStartedJobAsTimedOut(unittest.IsolatedAsyncioTestCase):
    async def test_job_started_before_deadline_returns_its_real_result(self) -> None:
        from mellyn.api import _SerializedAuthorizerExecutor
        from mellyn.credentials import Role

        executor = _SerializedAuthorizerExecutor(queue_timeout_seconds=5.0)
        entered = threading.Event()
        commits: list[str] = []

        def _blocker() -> str:
            entered.set()
            time.sleep(0.10)
            return "blocker"

        def _grant() -> str:
            time.sleep(0.40)  # starts at ~0.10 s, inside its 0.30 s deadline; finishes after it
            commits.append("grant")
            return "grant-issued"

        try:
            t1 = asyncio.create_task(executor.run(_blocker, role=Role.AGENT))
            for _ in range(200):
                if entered.is_set():
                    break
                await asyncio.sleep(0.005)
            self.assertTrue(entered.is_set())

            result = await executor.run(_grant, role=Role.APPROVER, timeout_seconds=0.30)
            self.assertEqual(result, "grant-issued")  # previously HTTP 503 although the grant was committed
            self.assertEqual(commits, ["grant"])
            self.assertEqual(await t1, "blocker")
            self.assertEqual(executor.in_flight_count(), 0)
        finally:
            executor.close()

    async def test_job_still_queued_at_deadline_is_withdrawn_and_never_runs(self) -> None:
        from fastapi import HTTPException

        from mellyn.api import _SerializedAuthorizerExecutor
        from mellyn.credentials import Role

        executor = _SerializedAuthorizerExecutor(queue_timeout_seconds=5.0)
        entered = threading.Event()
        release = threading.Event()
        ran: list[str] = []

        def _blocker() -> str:
            entered.set()
            release.wait(timeout=5.0)
            return "blocker"

        try:
            t1 = asyncio.create_task(executor.run(_blocker, role=Role.AGENT))
            for _ in range(200):
                if entered.is_set():
                    break
                await asyncio.sleep(0.005)
            with self.assertRaises(HTTPException) as ctx:
                await executor.run(lambda: ran.append("late"), role=Role.APPROVER, timeout_seconds=0.05)
            self.assertEqual(ctx.exception.status_code, 503)
            release.set()
            await t1
            self.assertEqual(await executor.run(lambda: "sentinel", role=Role.AGENT), "sentinel")
            self.assertEqual(ran, [])
            self.assertEqual(executor.in_flight_count(), 0)
        finally:
            release.set()
            executor.close()


class _TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)


class TestRotationDeferredWhileActiveLedgerIsInUse(_TmpCase):
    def test_permission_error_on_move_is_reported_as_busy_on_windows_only(self) -> None:
        path = self.root / "a.jsonl"
        path.write_bytes(b"x\n")
        with (
            mock.patch.object(audit_storage.os, "link", side_effect=OSError("no hard links"), create=True),
            mock.patch.object(Path, "rename", side_effect=PermissionError(13, "in use")),
        ):
            with mock.patch.object(sys, "platform", "win32"):
                with self.assertRaises(LedgerRotationBusyError):
                    audit_storage._move_to_segment(path, segment_index=1)
            with mock.patch.object(sys, "platform", "linux"):
                with self.assertRaises(LedgerIntegrityError) as ctx:
                    audit_storage._move_to_segment(path, segment_index=1)
                self.assertNotIsInstance(ctx.exception, LedgerRotationBusyError)
        self.assertEqual(path.read_bytes(), b"x\n")
        self.assertFalse(segment_path_for(path, 1).exists())

    def _record(self, logger: AuditLogger, n: int) -> None:
        logger.record_taint(session_id="s", taint_count=n, taint_sources=(f"t:{n}",))

    def test_appends_keep_working_and_rotation_resumes_once_the_handle_closes(self) -> None:
        path = self.root / "gw.jsonl"
        logger, handle = AuditLogger.open_chained(path, source="authorizer", max_segment_entries=2)
        self.addCleanup(handle.close)
        self._record(logger, 0)
        self._record(logger, 1)  # active segment is now at its 2-entry threshold

        busy = LedgerRotationBusyError("in use")
        with (
            mock.patch.object(core_audit, "_ROTATION_RETRY_BACKOFF_SECONDS", 0.0),
            mock.patch.object(core_audit, "_move_to_segment", side_effect=busy),
        ):
            for i in range(2, 5):
                self._record(logger, i)  # previously AuditChainError on every append
        self.assertEqual(logger.rotation_deferrals, 3)
        self.assertEqual(logger.rotation_count, 0)
        self.assertFalse(segment_path_for(path, 1).exists())

        with mock.patch.object(core_audit, "_ROTATION_RETRY_BACKOFF_SECONDS", 0.0):
            self._record(logger, 5)
        self.assertEqual(logger.rotation_count, 1)
        self.assertTrue(segment_path_for(path, 1).exists())
        handle.close()

        verified = verify_gateway_audit_file(path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.segment_count, 2)
        self.assertEqual(verified.entry_count, 7)  # 6 records + 1 continuation

    def test_backoff_skips_retries_until_it_expires(self) -> None:
        path = self.root / "bo.jsonl"
        logger, handle = AuditLogger.open_chained(path, source="authorizer", max_segment_entries=1)
        self.addCleanup(handle.close)
        self._record(logger, 0)
        move = mock.Mock(side_effect=LedgerRotationBusyError("in use"))
        with mock.patch.object(core_audit, "_move_to_segment", move):
            for i in range(1, 4):
                self._record(logger, i)
        self.assertEqual(move.call_count, 1)  # one attempt, then backoff: no full re-read on every append
        self.assertEqual(logger.rotation_deferrals, 1)

    @unittest.skipUnless(sys.platform == "win32", "Windows refuses to rename a file another handle has open")
    def test_real_open_reader_handle_on_windows(self) -> None:
        path = self.root / "win.jsonl"
        logger, handle = AuditLogger.open_chained(path, source="authorizer", max_segment_entries=2)
        self.addCleanup(handle.close)
        self._record(logger, 0)
        self._record(logger, 1)
        with (
            mock.patch.object(core_audit, "_ROTATION_RETRY_BACKOFF_SECONDS", 0.0),
            open(path, "rb"),  # a reader, log shipper or `mellyn verify` holding the active ledger open
        ):
            self._record(logger, 2)
            self._record(logger, 3)
        self.assertGreaterEqual(logger.rotation_deferrals, 1)
        with mock.patch.object(core_audit, "_ROTATION_RETRY_BACKOFF_SECONDS", 0.0):
            self._record(logger, 4)
        self.assertEqual(logger.rotation_count, 1)
        handle.close()
        verified = verify_gateway_audit_file(path)
        self.assertTrue(verified.valid, verified.reason)


class TestGrantRefundedWhenDecisionCannotBeAudited(_TmpCase):
    def _run(self, store_factory: type[InMemoryStateStore] | type[SqliteStateStore], *, max_uses: int) -> None:
        workspace = self.root / f"ws_{store_factory.__name__}_{max_uses}"
        workspace.mkdir()
        store = InMemoryStateStore() if store_factory is InMemoryStateStore else SqliteStateStore(workspace / "s.db")
        t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        with Authorizer(workspace_root=workspace, state_store=store) as auth:
            sid = auth.create_session(now=t0)
            grant = auth.issue_grant(
                session_id=sid,
                tool_name="git_push",
                arguments={"branch": "feature/x"},
                approved_by="reviewer@example.test",
                max_uses=max_uses,
                now=t0,
            )
            call = ToolCallRequest(sid, "git_push", {"branch": "feature/x"})

            with mock.patch.object(auth.audit, "record", side_effect=AuditChainError("ledger unavailable")):
                with self.assertRaises(AuditChainError):
                    auth.authorize(call, now=t0 + timedelta(seconds=1))

            # Every use is still available: the failed call never returned ALLOW and was never audited.
            for i in range(max_uses):
                res = auth.authorize(call, now=t0 + timedelta(seconds=2 + i))
                self.assertEqual(res.decision, Decision.ALLOW, res.reasons)
                self.assertEqual(res.grant_id, grant.grant_id)
            spent = auth.authorize(call, now=t0 + timedelta(seconds=10))
            self.assertEqual(spent.decision, Decision.REQUIRE_APPROVAL)

    def test_in_memory_single_use(self) -> None:
        self._run(InMemoryStateStore, max_uses=1)

    def test_in_memory_multi_use(self) -> None:
        self._run(InMemoryStateStore, max_uses=3)

    def test_sqlite_single_use(self) -> None:
        self._run(SqliteStateStore, max_uses=1)

    def test_sqlite_multi_use(self) -> None:
        self._run(SqliteStateStore, max_uses=3)

    def test_restore_never_resurrects_expired_grant_or_adds_unspent_uses(self) -> None:
        for store_cls in (InMemoryStateStore, SqliteStateStore):
            with self.subTest(store=store_cls.__name__):
                workspace = self.root / f"ws_restore_{store_cls.__name__}"
                workspace.mkdir()
                store: InMemoryStateStore | SqliteStateStore = (
                    InMemoryStateStore() if store_cls is InMemoryStateStore else SqliteStateStore(workspace / "s.db")
                )
                t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
                with Authorizer(workspace_root=workspace, state_store=store) as auth:
                    sid = auth.create_session(now=t0)
                    grant = auth.issue_grant(
                        session_id=sid,
                        tool_name="git_push",
                        arguments={},
                        approved_by="r@example.test",
                        ttl_seconds=60,
                        now=t0,
                    )
                    # Nothing spent yet: nothing to give back.
                    self.assertFalse(store.restore_grant(grant, now=t0))
                    self.assertTrue(store.consume_grant(grant.grant_id, now=t0))
                    # Past expiry: never re-created.
                    self.assertFalse(store.restore_grant(grant, now=t0 + timedelta(seconds=61)))
                    self.assertEqual(store.list_usable_grants(sid, now=t0), [])


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
