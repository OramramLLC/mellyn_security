"""Concurrency, queue-isolation, ghost-mutation, and single-pass JSON tests for `mellyn.api`."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

HAS_FASTAPI = all(importlib.util.find_spec(name) is not None for name in ("fastapi", "httpx"))


def _make_credentials() -> tuple[Any, dict[str, str], dict[str, str]]:
    from mellyn.credentials import CredentialConfig, key_digest

    pepper = secrets.token_urlsafe(32)
    agent_key = secrets.token_urlsafe(32)
    approver_key = secrets.token_urlsafe(32)
    creds = CredentialConfig.from_env(
        {
            "MELLYN_API_KEY_PEPPER": pepper,
            "MELLYN_AGENT_KEY_DIGEST": key_digest(agent_key, pepper),
            "MELLYN_APPROVER_KEY_DIGEST": key_digest(approver_key, pepper),
        }
    )
    return creds, {"X-Mellyn-API-Key": agent_key}, {"X-Mellyn-API-Key": approver_key}


@unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
class TestApiSinglePassAndQueueIsolation(unittest.TestCase):
    """Verify single-pass strict JSON parsing, non-blocking /healthz, and approver queue isolation."""

    def test_single_pass_strict_json_parsing_skips_second_decode(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn import api as api_mod

        creds, agent_hdr, _ = _make_credentials()
        with tempfile.TemporaryDirectory() as tmp:
            client = TestClient(api_mod.create_app(Path(tmp), credentials=creds))
            sid = client.post("/v1/sessions", headers=agent_hdr).json()["session_id"]

            caller_files: list[str] = []
            orig_loads = json.loads

            def _spy_loads(*args: Any, **kwargs: Any) -> Any:
                import traceback

                frames = traceback.extract_stack(limit=4)
                if len(frames) >= 2:
                    caller_files.append(frames[-2].filename.replace("\\", "/"))
                return orig_loads(*args, **kwargs)

            with (
                unittest.mock.patch("json.loads", side_effect=_spy_loads),
                unittest.mock.patch("mellyn.api.strict_json_loads", wraps=api_mod.strict_json_loads) as mock_strict,
            ):
                resp = client.post(
                    "/v1/agent/authorize",
                    headers=agent_hdr,
                    json={"session_id": sid, "tool_name": "git_status", "arguments": {"path": "README.md"}},
                )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(mock_strict.call_count, 1)
            # Starlette/FastAPI must reuse scope[_PARSED_JSON_SCOPE_KEY] with zero extra json.loads calls.
            self.assertFalse(any("starlette" in p or "fastapi" in p for p in caller_files), caller_files)

            dup = client.post(
                "/v1/agent/authorize",
                headers={**agent_hdr, "Content-Type": "application/json"},
                content=b'{"session_id":"a","session_id":"b","tool_name":"git_status"}',
            )
            self.assertEqual(dup.status_code, 400)

            bad_schema = client.post(
                "/v1/agent/authorize",
                headers=agent_hdr,
                json={"session_id": sid, "tool_name": 123},
            )
            self.assertEqual(bad_schema.status_code, 422)

    def test_healthz_stays_responsive_while_worker_is_blocked(self) -> None:
        import httpx

        from mellyn.api import create_app
        from mellyn.state_store import InMemoryStateStore

        entered = threading.Event()
        release = threading.Event()

        class _BlockingCreateStore(InMemoryStateStore):
            def create_session(
                self,
                session_id: str,
                *,
                now: datetime,
                session_ttl_seconds: int | None,
                max_sessions: int,
            ) -> None:
                entered.set()
                release.wait(timeout=5.0)
                super().create_session(
                    session_id,
                    now=now,
                    session_ttl_seconds=session_ttl_seconds,
                    max_sessions=max_sessions,
                )

        creds, agent_hdr, _ = _make_credentials()

        async def _scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(
                    Path(tmp),
                    credentials=creds,
                    state_store=_BlockingCreateStore(),
                    allow_ephemeral_audit=True,
                )
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    pending = asyncio.create_task(client.post("/v1/sessions", headers=agent_hdr))
                    for _ in range(100):
                        if entered.is_set():
                            break
                        await asyncio.sleep(0.01)
                    self.assertTrue(entered.is_set())

                    health = await asyncio.wait_for(client.get("/healthz"), timeout=1.0)
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json(), {"status": "ok", "durable_audit": False})

                    release.set()
                    created = await asyncio.wait_for(pending, timeout=2.0)
                    self.assertEqual(created.status_code, 201)

        asyncio.run(_scenario())

    def test_agent_queue_cap_fails_closed_429_without_starving_approver(self) -> None:
        import httpx

        from mellyn.api import create_app
        from mellyn.models import ApprovalGrant
        from mellyn.state_store import InMemoryStateStore, SessionSnapshot

        first_entered = threading.Event()
        release = threading.Event()
        arm_block = False
        execution_order: list[str] = []

        class _OrderedBlockingStore(InMemoryStateStore):
            def touch_session(
                self,
                session_id: str,
                *,
                now: datetime,
                session_ttl_seconds: int | None,
            ) -> SessionSnapshot | None:
                if arm_block:
                    if not first_entered.is_set():
                        execution_order.append("agent_first")
                        first_entered.set()
                        release.wait(timeout=5.0)
                    else:
                        execution_order.append("agent_queued")
                return super().touch_session(
                    session_id,
                    now=now,
                    session_ttl_seconds=session_ttl_seconds,
                )

            def issue_grants(
                self,
                grants: Sequence[ApprovalGrant],
                *,
                now: datetime,
                session_ttl_seconds: int | None,
            ) -> None:
                execution_order.append("approver_grant")
                super().issue_grants(grants, now=now, session_ttl_seconds=session_ttl_seconds)

        creds, agent_hdr, approver_hdr = _make_credentials()

        async def _scenario() -> None:
            nonlocal arm_block
            with tempfile.TemporaryDirectory() as tmp:
                app = create_app(
                    Path(tmp),
                    credentials=creds,
                    state_store=_OrderedBlockingStore(),
                    max_agent_in_flight=2,
                    max_approver_in_flight=2,
                    queue_timeout_seconds=5.0,
                )
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    sid = (await client.post("/v1/sessions", headers=agent_hdr)).json()["session_id"]
                    arm_block = True

                    # Slot 1 enters and blocks the single worker thread.
                    t1 = asyncio.create_task(
                        client.post(
                            "/v1/agent/authorize",
                            headers=agent_hdr,
                            json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                        )
                    )
                    for _ in range(100):
                        if first_entered.is_set():
                            break
                        await asyncio.sleep(0.01)
                    self.assertTrue(first_entered.is_set())

                    # Slot 2 fills the remaining agent capacity.
                    t2 = asyncio.create_task(
                        client.post(
                            "/v1/agent/authorize",
                            headers=agent_hdr,
                            json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                        )
                    )
                    await asyncio.sleep(0.02)

                    # Slot 3 is immediately rejected with 429 (fail-closed agent cap).
                    r3 = await client.post(
                        "/v1/agent/authorize",
                        headers=agent_hdr,
                        json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                    )
                    self.assertEqual(r3.status_code, 429)

                    # Approver route still has reserved capacity and runs BEFORE queued agent slot 2.
                    t_approver = asyncio.create_task(
                        client.post(
                            f"/v1/sessions/{sid}/grants",
                            headers=approver_hdr,
                            json={
                                "tool_name": "git_push",
                                "arguments": {"branch": "main"},
                                "approved_by": "sec-reviewer@example.com",
                            },
                        )
                    )
                    await asyncio.sleep(0.05)

                    release.set()
                    r1, r2, r_approver = await asyncio.gather(t1, t2, t_approver)
                    self.assertEqual(r1.status_code, 200)
                    self.assertEqual(r2.status_code, 200)
                    self.assertEqual(r_approver.status_code, 201)

                    self.assertEqual(execution_order, ["agent_first", "approver_grant", "agent_queued"])

        asyncio.run(_scenario())

    def test_lifespan_drains_worker_before_closing_state_and_audit(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn.api import create_app_from_env
        from mellyn.credentials import key_digest
        from mellyn.ir_lab.verify_chain import verify_chain

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            audit_path = Path(tmp) / "audit.jsonl"
            state_db = Path(tmp) / "state.db"
            pepper = secrets.token_urlsafe(32)
            agent_key = secrets.token_urlsafe(32)
            approver_key = secrets.token_urlsafe(32)
            env = {
                "MELLYN_WORKSPACE_ROOT": str(ws),
                "MELLYN_REQUIRE_WORKSPACE_MOUNT": "0",
                "MELLYN_AUDIT_LOG_PATH": str(audit_path),
                "MELLYN_STATE_DB_PATH": str(state_db),
                "MELLYN_API_KEY_PEPPER": pepper,
                "MELLYN_AGENT_KEY_DIGEST": key_digest(agent_key, pepper),
                "MELLYN_APPROVER_KEY_DIGEST": key_digest(approver_key, pepper),
            }
            with unittest.mock.patch.dict(os.environ, env, clear=True):
                with TestClient(create_app_from_env()) as client:
                    hdr = {"X-Mellyn-API-Key": agent_key}
                    sid = client.post("/v1/sessions", headers=hdr).json()["session_id"]
                    res = client.post(
                        "/v1/agent/authorize",
                        headers=hdr,
                        json={"session_id": sid, "tool_name": "git_status", "arguments": {}},
                    )
                    self.assertEqual(res.status_code, 200)
            rep = verify_chain(audit_path)
            self.assertTrue(rep.valid)
            self.assertEqual(rep.entry_count, 1)


@unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
class TestSerializedExecutorGhostMutationGuard(unittest.IsolatedAsyncioTestCase):
    """Verify cancelled or expired queued jobs never execute side effects."""

    async def test_cancelled_and_expired_jobs_never_execute(self) -> None:
        from fastapi import HTTPException

        from mellyn.api import _SerializedAuthorizerExecutor
        from mellyn.credentials import Role

        executor = _SerializedAuthorizerExecutor(
            max_agent_in_flight=4,
            max_approver_in_flight=2,
            queue_timeout_seconds=5.0,
        )
        entered = threading.Event()
        release = threading.Event()
        ghost_calls = 0

        def _blocking() -> str:
            entered.set()
            release.wait(timeout=5.0)
            return "job1"

        def _ghost() -> str:
            nonlocal ghost_calls
            ghost_calls += 1
            return "ghost"

        try:
            t1 = asyncio.create_task(executor.run(_blocking, role=Role.AGENT, timeout_seconds=5.0))
            for _ in range(100):
                if entered.is_set():
                    break
                await asyncio.sleep(0.01)
            self.assertTrue(entered.is_set())

            # Cancelled while waiting in queue
            t2 = asyncio.create_task(executor.run(_ghost, role=Role.AGENT, timeout_seconds=5.0))
            await asyncio.sleep(0.02)
            t2.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t2

            # Timed out while waiting in queue
            with self.assertRaises(HTTPException) as ctx:
                await executor.run(_ghost, role=Role.AGENT, timeout_seconds=0.05)
            self.assertEqual(ctx.exception.status_code, 503)

            release.set()
            self.assertEqual(await t1, "job1")

            # Sentinel job confirms queue drained cleanly past t2/t3 without running _ghost.
            self.assertEqual(await executor.run(lambda: "sentinel", role=Role.AGENT), "sentinel")
            self.assertEqual(ghost_calls, 0)
            self.assertEqual(executor.in_flight_count(), 0)
        finally:
            release.set()
            executor.close()


@unittest.skipUnless(HAS_FASTAPI, "fastapi and httpx are not installed")
class TestApiCanonicalizationAndTcpNoDelay(unittest.TestCase):
    """Verify single-pass canonical_json/args_sha256 reuse and TCP_NODELAY socket binding."""

    def test_single_pass_canonical_json_on_authorize_and_grant(self) -> None:
        from fastapi.testclient import TestClient

        from mellyn import api as api_mod
        from mellyn import audit as audit_mod
        from mellyn import authorizer as authorizer_mod
        from mellyn import models as models_mod

        creds, agent_hdr, approver_hdr = _make_credentials()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            audit_path = Path(tmp) / "audit.jsonl"
            logger, handle = audit_mod.AuditLogger.open_chained(audit_path, source="authorizer")
            try:
                app = api_mod.create_app(ws, credentials=creds, audit_logger=logger)
                with TestClient(app) as client:
                    sid = client.post("/v1/sessions", headers=agent_hdr).json()["session_id"]

                    calls = 0
                    orig_canon = models_mod.canonical_json

                    def _spy_canon(value: Any) -> str:
                        nonlocal calls
                        calls += 1
                        return orig_canon(value)

                    with (
                        unittest.mock.patch.object(models_mod, "canonical_json", side_effect=_spy_canon),
                        unittest.mock.patch.object(api_mod, "canonical_json", side_effect=_spy_canon),
                        unittest.mock.patch.object(authorizer_mod, "canonical_json", side_effect=_spy_canon),
                        unittest.mock.patch.object(audit_mod, "canonical_json", side_effect=_spy_canon),
                    ):
                        # 1. Clean ALLOW
                        calls = 0
                        allow_args = {"path": "README.md", "flag": True}
                        r_allow = client.post(
                            "/v1/agent/authorize",
                            headers=agent_hdr,
                            json={"session_id": sid, "tool_name": "git_status", "arguments": allow_args},
                        )
                        self.assertEqual(r_allow.status_code, 200)
                        self.assertEqual(r_allow.json()["decision"], "allow")
                        self.assertEqual(calls, 1)

                        # 2. Human grant issuance
                        calls = 0
                        grant_args = {"argv": ["git", "push", "origin", "feature/x"]}
                        r_grant = client.post(
                            f"/v1/sessions/{sid}/grants",
                            headers=approver_hdr,
                            json={
                                "tool_name": "git_push",
                                "arguments": grant_args,
                                "approved_by": "sec-reviewer@example.com",
                            },
                        )
                        self.assertEqual(r_grant.status_code, 201)
                        self.assertEqual(calls, 1)

                        # 3. Grant-matched authorize retry
                        calls = 0
                        r_retry = client.post(
                            "/v1/agent/authorize",
                            headers=agent_hdr,
                            json={"session_id": sid, "tool_name": "git_push", "arguments": grant_args},
                        )
                        self.assertEqual(r_retry.status_code, 200)
                        self.assertEqual(r_retry.json()["decision"], "allow")
                        self.assertEqual(calls, 1)

                expected_allow_sha = audit_mod.hash_arguments(allow_args)
                expected_grant_sha = audit_mod.hash_arguments(grant_args)
                events = logger.events
                self.assertEqual(events[0].args_sha256, expected_allow_sha)
                self.assertEqual(events[-1].args_sha256, expected_grant_sha)
            finally:
                handle.close()

    def test_bind_tcp_nodelay_socket_sets_option(self) -> None:
        from mellyn.api import bind_tcp_nodelay_socket

        sock = bind_tcp_nodelay_socket("127.0.0.1", 0)
        try:
            self.assertNotEqual(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 0)
            _, port = sock.getsockname()[:2]
            self.assertGreater(port, 0)
        finally:
            sock.close()

    def test_main_loads_uvicorn_via_importlib_and_serves_tcp_nodelay_socket(self) -> None:
        from mellyn import api as api_mod

        fake_app = unittest.mock.MagicMock()
        fake_sock = unittest.mock.MagicMock(spec=socket.socket)
        fake_server = unittest.mock.MagicMock()
        fake_config = unittest.mock.MagicMock()
        fake_uvicorn = types.SimpleNamespace(
            Config=unittest.mock.MagicMock(return_value=fake_config),
            Server=unittest.mock.MagicMock(return_value=fake_server),
        )
        orig_import_module = importlib.import_module
        loaded_modules: list[str] = []

        def _fake_import_module(name: str, package: str | None = None) -> Any:
            loaded_modules.append(name)
            if name == "uvicorn":
                return fake_uvicorn
            return orig_import_module(name, package)

        with (
            unittest.mock.patch.object(api_mod, "create_app_from_env", return_value=fake_app) as mock_create_app,
            unittest.mock.patch.object(api_mod, "bind_tcp_nodelay_socket", return_value=fake_sock) as mock_bind,
            unittest.mock.patch.object(api_mod.importlib, "import_module", side_effect=_fake_import_module),
        ):
            rc = api_mod.main(["--host", "127.0.0.1", "--port", "0"])

        self.assertEqual(rc, 0)
        self.assertIn("uvicorn", loaded_modules)
        mock_create_app.assert_called_once_with()
        mock_bind.assert_called_once_with("127.0.0.1", 0, backlog=2048)
        fake_uvicorn.Config.assert_called_once_with(fake_app, host="127.0.0.1", port=0)
        fake_uvicorn.Server.assert_called_once_with(fake_config)
        fake_server.run.assert_called_once_with(sockets=[fake_sock])
        fake_sock.close.assert_called_once_with()
