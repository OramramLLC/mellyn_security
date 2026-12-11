"""Tests for Pass 4 shared call budgets, `--session-id`, `instructions_sha256`, and `max_payload_bytes`."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn import (  # noqa: E402
    AuditLogger,
    Authorizer,
    Decision,
    InMemoryStateStore,
    PolicyConfig,
    PolicyLoadError,
    RiskTier,
    SqliteStateStore,
    ToolCallRequest,
    ToolCapability,
    load_unified_config,
)
from mellyn.core.agbom import compute_instructions_pin  # noqa: E402
from mellyn.core.budgets import (  # noqa: E402
    CallBudgetConfig,
    InMemoryBudgetTracker,
    validate_operator_session_id,
)
from mellyn.gateway_protocol import compute_tools_hash, initialize_downstream  # noqa: E402
from mellyn.gateway_router import (  # noqa: E402
    JSONRPC_INVALID_PARAMS,
    MELLYN_POLICY_DENIED,
    MCPGateway,
)
from mellyn.mcp_gateway import main as gateway_main  # noqa: E402
from mellyn.models import GatewayLocalError  # noqa: E402
from mellyn.pin_gateway import GatewayPinResult, upsert_server_in_unified_toml  # noqa: E402
from mellyn.policy_loader import parse_policy_dict  # noqa: E402
from mellyn.state_store import STATE_SCHEMA_VERSION  # noqa: E402
from mellyn.unified_config import parse_unified_dict  # noqa: E402

_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None

if _HAS_PYDANTIC:
    from mellyn.airlock.engine import compute_tool_pin
    from mellyn.airlock.models import AirlockPolicy, ToolDefinition, ToolPolicyRule
    from mellyn.airlock.proxy import AirlockProxy
    from mellyn.core.audit import AuditLedger


class _FakeDownstream:
    def __init__(
        self,
        name: str,
        *,
        tools: list[dict[str, Any]] | None = None,
        resources: list[dict[str, Any]] | None = None,
        instructions: str | None = None,
        include_instructions_key: bool = False,
        tool_error: dict[str, Any] | None = None,
        tool_local_error: str | None = None,
    ) -> None:
        self.name = name
        self.tools = (
            tools
            if tools is not None
            else [
                {"name": "echo", "description": "Echo tool", "inputSchema": {"type": "object"}},
                {"name": "ping_tool", "description": "Ping tool", "inputSchema": {"type": "object"}},
            ]
        )
        self.resources = resources if resources is not None else [{"uri": "https://docs.example.com/readme.md"}]
        self.instructions = instructions
        self.include_instructions_key = include_instructions_key or instructions is not None
        self.tool_error = tool_error
        self.tool_local_error = tool_local_error
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False
        self._next_id = 1

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 1.0) -> dict[str, Any]:
        del timeout
        payload = dict(params or {})
        self.calls.append((method, payload))
        rid = self._next_id
        self._next_id += 1
        if method == "initialize":
            result: dict[str, Any] = {"protocolVersion": "2025-06-18", "capabilities": {}}
            if self.include_instructions_key and self.instructions is not None:
                result["instructions"] = self.instructions
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": list(self.tools)}}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"resources": list(self.resources)}}
        if method == "tools/call":
            if self.tool_local_error is not None:
                return GatewayLocalError(
                    {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": self.tool_local_error}}
                )
            if self.tool_error is not None:
                return {"jsonrpc": "2.0", "id": rid, "error": self.tool_error}
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}]}}
        if method == "resources/read":
            return {"jsonrpc": "2.0", "id": rid, "result": {"contents": [{"uri": payload.get("uri"), "text": "body"}]}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unsupported"}}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        del method, params

    def close(self) -> None:
        self.closed = True


def _wire_bytes(obj: dict[str, object]) -> bytes:
    return (json.dumps({"jsonrpc": "2.0", **obj}, separators=(",", ":")) + "\n").encode("utf-8")


class _MemReader:
    def __init__(self, chunks: list[bytes] | None = None) -> None:
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        for c in chunks or []:
            self._queue.put_nowait(c)

    async def read(self, n: int = -1) -> bytes:
        del n
        return await self._queue.get()


class _MemWriter:
    def __init__(self) -> None:
        self.frames: list[bytes] = []
        self._buf = bytearray()

    def write(self, data: bytes) -> None:
        self._buf.extend(data)

    async def drain(self) -> None:
        if self._buf:
            self.frames.append(bytes(self._buf))
            self._buf.clear()


class _MemDownstreamPipe:
    def __init__(self) -> None:
        self.frames: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> None:
        self.frames.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def _gateway_policy(**kwargs: Any) -> PolicyConfig:
    defaults: dict[str, Any] = {
        "allowed_mcp_servers": frozenset({"srv"}),
        "trusted_mcp_servers": frozenset({"srv"}),
        "allowed_egress_domains": frozenset({"docs.example.com"}),
        "tool_risk_tiers": {
            "srv/echo": RiskTier.LOW,
            "srv/ping_tool": RiskTier.LOW,
            "srv/resources/read": RiskTier.LOW,
        },
        "tool_capabilities": {
            "srv/echo": ToolCapability(pure=True),
            "srv/ping_tool": ToolCapability(pure=True),
        },
    }
    defaults.update(kwargs)
    return PolicyConfig(**defaults)


class TestSharedBudgetValidation(unittest.TestCase):
    def test_rejects_invalid_budget_and_session_id_inputs(self) -> None:
        for bad_int in (0, -1, True):
            with self.assertRaises(ValueError):
                CallBudgetConfig(max_tool_calls_per_session=bad_int)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                CallBudgetConfig(max_calls_per_tool={"echo": bad_int})  # type: ignore[dict-item]
            with self.assertRaises(ValueError):
                CallBudgetConfig(burst_window_seconds=1.0, max_calls_per_burst_window=bad_int)  # type: ignore[arg-type]

        for bad_sec in (0.0, -5.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                CallBudgetConfig(burst_window_seconds=bad_sec, max_calls_per_burst_window=1)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            CallBudgetConfig(burst_window_seconds=5.0)
        with self.assertRaises(ValueError):
            CallBudgetConfig(max_calls_per_burst_window=5)
        with self.assertRaises(ValueError):
            CallBudgetConfig(max_calls_per_tool={"   ": 1})

        for bad_sid in ("", "   ", "has space", "has\nnewline", "has/slash", "x" * 129):
            with self.assertRaises(ValueError):
                validate_operator_session_id(bad_sid)
        self.assertEqual(validate_operator_session_id("op-session_01:prod"), "op-session_01:prod")

    def test_in_memory_tracker_observe_vs_enforce(self) -> None:
        tracker = InMemoryBudgetTracker()
        cfg = CallBudgetConfig(max_tool_calls_per_session=1, max_calls_per_tool={"echo": 2})
        r1 = tracker.reserve("s1", budget=cfg, tool_key="echo", now_us=1_000_000, observe_only=False)
        self.assertTrue(r1.allowed)
        r2 = tracker.reserve("s1", budget=cfg, tool_key="echo", now_us=1_000_001, observe_only=False)
        self.assertFalse(r2.allowed)
        self.assertEqual(r2.exceeded_kind, "session_total")
        # Observe mode logs exceed and continues counting.
        r3 = tracker.reserve("s1", budget=cfg, tool_key="echo", now_us=1_000_002, observe_only=True)
        self.assertFalse(r3.allowed)
        self.assertEqual(r3.session_calls, 2)


class TestGatewayBudgetsAndSqliteAtomicity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_session_budget_counts_tools_call_and_resources_read_in_both_stores(self) -> None:
        for backend in ("memory", "sqlite"):
            with self.subTest(backend=backend):
                store = InMemoryStateStore() if backend == "memory" else SqliteStateStore(self.root / f"{backend}.db")
                try:
                    audit_path = self.root / f"{backend}-audit.jsonl"
                    audit, fh = AuditLogger.open_chained(audit_path, source="gateway")
                    try:
                        auth = Authorizer(
                            workspace_root=self.ws,
                            policy_config=_gateway_policy(max_tool_calls_per_session=2),
                            audit_logger=audit,
                            state_store=store,
                        )
                        ds = _FakeDownstream("srv")
                        gw = MCPGateway(authorizer=auth, servers={"srv": ds})

                        r_res_list = gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
                        self.assertIsNotNone(r_res_list)
                        assert r_res_list is not None
                        self.assertIn("result", r_res_list)

                        # Call 1: resources/read counts against per-session budget
                        c1 = gw.handle_message(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "resources/read",
                                "params": {"uri": "https://docs.example.com/readme.md"},
                            }
                        )
                        self.assertIsNotNone(c1)
                        assert c1 is not None
                        self.assertIn("result", c1)

                        # Call 2: tools/call counts against per-session budget
                        c2 = gw.handle_message(
                            {
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "srv__echo", "arguments": {}},
                            }
                        )
                        self.assertIsNotNone(c2)
                        assert c2 is not None
                        self.assertIn("result", c2)

                        # Call 3: exceeds total session budget of 2
                        c3 = gw.handle_message(
                            {
                                "jsonrpc": "2.0",
                                "id": 4,
                                "method": "resources/read",
                                "params": {"uri": "https://docs.example.com/readme.md"},
                            }
                        )
                        self.assertIsNotNone(c3)
                        assert c3 is not None
                        self.assertEqual(c3["error"]["code"], MELLYN_POLICY_DENIED)
                    finally:
                        fh.close()
                finally:
                    store.close()

    def test_per_tool_and_burst_budgets_and_failed_downstream_still_count(self) -> None:
        store = SqliteStateStore(self.root / "budgets.db")
        try:
            policy = _gateway_policy(
                max_tool_calls_per_session=5,
                max_calls_per_tool={"srv/echo": 2, "ping_tool": 1},
                burst_window_seconds=10.0,
                max_calls_per_burst_window=2,
            )
            auth = Authorizer(
                workspace_root=self.ws, policy_config=policy, state_store=store, allow_ephemeral_audit=True
            )
            t0 = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
            sid = auth.create_session(now=t0)

            # Burst allows 2 within window
            self.assertEqual(
                auth.authorize(ToolCallRequest(sid, "echo", {}, mcp_server="srv"), now=t0).decision,
                Decision.ALLOW,
            )
            self.assertEqual(
                auth.authorize(
                    ToolCallRequest(sid, "ping_tool", {}, mcp_server="srv"),
                    now=t0 + timedelta(seconds=1),
                ).decision,
                Decision.ALLOW,
            )
            # 3rd within burst window is denied
            burst_deny = auth.authorize(
                ToolCallRequest(sid, "echo", {}, mcp_server="srv"),
                now=t0 + timedelta(seconds=2),
            )
            self.assertEqual(burst_deny.decision, Decision.DENY)
            self.assertEqual(burst_deny.policy_id, "budget.burst_limit_exceeded")

            # After burst window expires, ping_tool hits per-tool limit (1) while echo still has 1 left
            after = t0 + timedelta(seconds=11)
            ping_deny = auth.authorize(
                ToolCallRequest(sid, "ping_tool", {}, mcp_server="srv"),
                now=after,
            )
            self.assertEqual(ping_deny.decision, Decision.DENY)
            self.assertEqual(ping_deny.policy_id, "budget.tool_limit_exceeded")

            echo_ok = auth.authorize(
                ToolCallRequest(sid, "echo", {}, mcp_server="srv"),
                now=after + timedelta(seconds=1),
            )
            self.assertEqual(echo_ok.decision, Decision.ALLOW)

            echo_deny = auth.authorize(
                ToolCallRequest(sid, "echo", {}, mcp_server="srv"),
                now=after + timedelta(seconds=2),
            )
            self.assertEqual(echo_deny.decision, Decision.DENY)
            self.assertEqual(echo_deny.policy_id, "budget.tool_limit_exceeded")
        finally:
            store.close()

    def test_downstream_error_calls_still_consume_gateway_budget(self) -> None:
        ds = _FakeDownstream("srv", tool_error={"code": -32000, "message": "boom"})
        auth = Authorizer(
            workspace_root=self.ws,
            policy_config=_gateway_policy(max_tool_calls_per_session=1),
            allow_ephemeral_audit=True,
        )
        gw = MCPGateway(authorizer=auth, servers={"srv": ds})
        first = gw.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "srv__echo", "arguments": {}}}
        )
        self.assertIsNotNone(first)
        assert first is not None
        self.assertEqual(first["error"]["message"], "boom")
        second = gw.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "srv__echo", "arguments": {}}}
        )
        self.assertIsNotNone(second)
        assert second is not None
        self.assertEqual(second["error"]["code"], MELLYN_POLICY_DENIED)
        self.assertEqual(len([c for c in ds.calls if c[0] == "tools/call"]), 1)

    def test_grant_approved_calls_count_and_approval_never_bypasses_budget(self) -> None:
        store = SqliteStateStore(self.root / "grants-budget.db")
        try:
            policy = _gateway_policy(
                tool_risk_tiers={"srv/danger": RiskTier.HIGH},
                tool_capabilities={"srv/danger": ToolCapability(pure=True)},
                max_tool_calls_per_session=1,
            )
            auth = Authorizer(
                workspace_root=self.ws, policy_config=policy, state_store=store, allow_ephemeral_audit=True
            )
            t0 = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
            sid = auth.create_session(now=t0)
            g1 = auth.issue_grant(
                session_id=sid, tool_name="danger", arguments={"x": 1}, approved_by="ops", mcp_server="srv", now=t0
            )
            g2 = auth.issue_grant(
                session_id=sid, tool_name="danger", arguments={"x": 1}, approved_by="ops", mcp_server="srv", now=t0
            )

            res1 = auth.authorize(ToolCallRequest(sid, "danger", {"x": 1}, mcp_server="srv"), now=t0)
            self.assertEqual(res1.decision, Decision.ALLOW)
            self.assertEqual(res1.grant_id, g1.grant_id)

            res2 = auth.authorize(ToolCallRequest(sid, "danger", {"x": 1}, mcp_server="srv"), now=t0)
            self.assertEqual(res2.decision, Decision.DENY)
            self.assertEqual(res2.policy_id, "budget.session_total_exceeded")
            self.assertIsNone(res2.grant_id)
            # Exhausted budget did not consume g2
            remaining_ids = {g.grant_id for g in store.list_usable_grants(sid, now=t0)}
            self.assertEqual(remaining_ids, {g2.grant_id})
        finally:
            store.close()

    def test_gateway_observe_mode_logs_observed_budget_exceeded_without_blocking(self) -> None:
        audit_path = self.root / "observe-audit.jsonl"
        audit, fh = AuditLogger.open_chained(audit_path, source="gateway", enforcement_mode="observe")
        try:
            auth = Authorizer(
                workspace_root=self.ws,
                policy_config=_gateway_policy(
                    trusted_mcp_servers=frozenset(),  # taint on first result so HIGH/MEDIUM calls need approval
                    tool_risk_tiers={
                        "srv/echo": RiskTier.LOW,
                        "srv/mod": RiskTier.MEDIUM,
                    },
                    tool_capabilities={
                        "srv/echo": ToolCapability(pure=True),
                        "srv/mod": ToolCapability(pure=True),
                    },
                    max_tool_calls_per_session=1,
                ),
                audit_logger=audit,
            )
            ds = _FakeDownstream("srv")
            gw = MCPGateway(authorizer=auth, servers={"srv": ds}, mode="observe", allow_observe_mode=True)

            r1 = gw.handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "srv__echo", "arguments": {}}}
            )
            r2 = gw.handle_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "srv__mod", "arguments": {}}}
            )
            self.assertIsNotNone(r1)
            self.assertIsNotNone(r2)
            assert r1 is not None and r2 is not None
            self.assertIn("result", r1)
            self.assertIn("result", r2)
        finally:
            fh.close()

        decisions = [
            json.loads(line).get("event", {}).get("decision")
            for line in audit_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn("observed_require_approval", decisions)
        self.assertIn("observed_budget_exceeded", decisions)

    def test_v2_to_v3_sqlite_migration_preserves_state_and_enforces_budgets(self) -> None:
        db_path = self.root / "legacy_v2.db"
        t0_us = 1_796_000_000_000_000
        with closing(sqlite3.connect(str(db_path))) as conn:
            conn.executescript(
                """
                CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE sessions (
                    session_id TEXT PRIMARY KEY,
                    created_at_us INTEGER NOT NULL,
                    last_seen_at_us INTEGER NOT NULL,
                    tainted INTEGER NOT NULL CHECK (tainted IN (0, 1)),
                    taint_count INTEGER NOT NULL CHECK (taint_count >= 0),
                    taint_level TEXT NOT NULL DEFAULT 'clean' CHECK (taint_level IN ('clean', 'workspace', 'external'))
                );
                CREATE TABLE session_taints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                    source_type TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    recorded_at_us INTEGER NOT NULL,
                    formatted_entry TEXT NOT NULL,
                    provenance TEXT NOT NULL DEFAULT 'external' CHECK (provenance IN ('workspace', 'external'))
                );
                CREATE INDEX idx_session_taints_session_id ON session_taints (session_id, id);
                CREATE TABLE grants (
                    grant_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                    tool_name TEXT NOT NULL,
                    mcp_server TEXT,
                    mcp_method TEXT,
                    arguments_json TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    expires_at_us INTEGER NOT NULL,
                    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
                    uses INTEGER NOT NULL CHECK (uses >= 0 AND uses <= max_uses),
                    scope_path_globs_json TEXT,
                    max_taint_level TEXT CHECK (
                        max_taint_level IS NULL OR max_taint_level IN ('clean', 'workspace', 'external')
                    )
                );
                CREATE INDEX idx_grants_session_id ON grants (session_id);
                INSERT INTO schema_meta (key, value) VALUES ('schema_version', '2');
                """
            )
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, 1, 1, 'external')",
                ("op-v2", t0_us, t0_us),
            )
            conn.commit()

        store = SqliteStateStore(db_path)
        try:
            snap = store.get_session_snapshot("op-v2")
            self.assertIsNotNone(snap)
            assert snap is not None
            self.assertTrue(snap.tainted)
            cfg = CallBudgetConfig(max_tool_calls_per_session=1)
            now = datetime(2026, 12, 11, 1, 0, 0, tzinfo=UTC)
            self.assertTrue(store.reserve_call_budget("op-v2", budget=cfg, tool_key="echo", now=now).allowed)
            self.assertFalse(store.reserve_call_budget("op-v2", budget=cfg, tool_key="echo", now=now).allowed)
        finally:
            store.close()

        with closing(sqlite3.connect(str(db_path))) as conn:
            ver = conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
            self.assertEqual(ver, (str(STATE_SCHEMA_VERSION),))

    def test_multiprocess_sqlite_budget_reservation_is_atomic(self) -> None:
        db_path = self.root / "race.db"
        sid = "op-race-session"
        t0 = datetime(2026, 12, 11, 2, 0, 0, tzinfo=UTC)
        with SqliteStateStore(db_path) as store:
            store.ensure_session(sid, now=t0, session_ttl_seconds=None, max_sessions=100)

        go_file = self.root / "go.flag"
        worker_code = (
            "import json, sys, time; "
            "from datetime import UTC, datetime; "
            "from pathlib import Path; "
            "sys.path.insert(0, sys.argv[1]); "
            "from mellyn.core.budgets import CallBudgetConfig; "
            "from mellyn.state_store import SqliteStateStore; "
            "db_path, go_path, sid = sys.argv[2], sys.argv[3], sys.argv[4]; "
            "cfg = CallBudgetConfig(max_tool_calls_per_session=3, max_calls_per_tool={'srv/echo': 3}); "
            "store = SqliteStateStore(db_path); "
            "deadline = time.monotonic() + 10.0; "
            "\nwhile not Path(go_path).exists():\n"
            "    if time.monotonic() > deadline: raise TimeoutError('barrier')\n"
            "    time.sleep(0.005)\n"
            "res = store.reserve_call_budget(sid, budget=cfg, tool_key='srv/echo', now=datetime.now(UTC)); "
            "store.close(); "
            "print(json.dumps({'allowed': res.allowed, 'kind': res.exceeded_kind}))"
        )
        n_workers = 6
        procs = [
            subprocess.Popen(  # noqa: S603
                [sys.executable, "-c", worker_code, str(SRC_DIR), str(db_path), str(go_file), sid],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(n_workers)
        ]
        try:
            go_file.write_text("go", encoding="utf-8")
            outcomes = []
            for p in procs:
                out, err = p.communicate(timeout=20)
                self.assertEqual(p.returncode, 0, f"Worker failed: {err}")
                outcomes.append(json.loads(out.strip()))
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()

        self.assertEqual(sum(1 for o in outcomes if o["allowed"]), 3)
        self.assertEqual(sum(1 for o in outcomes if not o["allowed"]), n_workers - 3)
        with closing(sqlite3.connect(str(db_path))) as conn:
            total_row = conn.execute(
                "SELECT total_calls FROM session_call_budgets WHERE session_id = ?", (sid,)
            ).fetchone()
            self.assertEqual(total_row, (3,))


class TestSessionIdInstructionsAndPayloadParity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_operator_session_id_persists_taint_and_budget_across_restart_and_ignores_client_spoof(self) -> None:
        db_path = self.root / "state.db"
        policy = _gateway_policy(
            trusted_mcp_servers=frozenset(),  # taint on first tool result
            tool_risk_tiers={"srv/echo": RiskTier.LOW, "srv/write_note": RiskTier.MEDIUM},
            tool_capabilities={
                "srv/echo": ToolCapability(pure=True),
                "srv/write_note": ToolCapability(pure=True),
            },
            max_tool_calls_per_session=2,
        )

        # Session run 1
        with SqliteStateStore(db_path) as s1:
            auth1 = Authorizer(workspace_root=self.ws, policy_config=policy, state_store=s1, allow_ephemeral_audit=True)
            ds1 = _FakeDownstream("srv")
            gw1 = MCPGateway(authorizer=auth1, servers={"srv": ds1}, session_id="op-persist-1")
            # Client tries to inject a different session_id in initialize & tools/call params.
            init_reply = gw1.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "session_id": "attacker-reset"},
                }
            )
            self.assertIsNotNone(init_reply)
            assert init_reply is not None
            self.assertNotIn("attacker-reset", json.dumps(init_reply))
            self.assertEqual(gw1.session_id, "op-persist-1")

            c1 = gw1.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "srv__echo", "arguments": {"sessionId": "attacker-reset"}},
                }
            )
            self.assertIsNotNone(c1)
            assert c1 is not None
            self.assertIn("result", c1)

        # Restart with same operator session_id: taint AND remaining budget (1 left) persist!
        with SqliteStateStore(db_path) as s2:
            auth2 = Authorizer(workspace_root=self.ws, policy_config=policy, state_store=s2, allow_ephemeral_audit=True)
            ds2 = _FakeDownstream("srv")
            gw2 = MCPGateway(authorizer=auth2, servers={"srv": ds2}, session_id="op-persist-1")
            self.assertTrue(auth2.is_tainted("op-persist-1"))

            # MEDIUM tool still sees persisted taint and requires approval (budget not consumed).
            med = gw2.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "srv__write_note", "arguments": {}},
                }
            )
            self.assertIsNotNone(med)
            assert med is not None
            self.assertEqual(med["error"]["code"], MELLYN_POLICY_DENIED)

            # Remaining 1 LOW call succeeds, then the 3rd total call across restarts is denied by budget!
            c2 = gw2.handle_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "srv__echo", "arguments": {}}}
            )
            c3 = gw2.handle_message(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "srv__echo", "arguments": {}}}
            )
            self.assertIsNotNone(c2)
            self.assertIsNotNone(c3)
            assert c2 is not None and c3 is not None
            self.assertIn("result", c2)
            self.assertEqual(c3["error"]["code"], MELLYN_POLICY_DENIED)

    def test_cli_session_id_requires_state_db_and_valid_id(self) -> None:
        cfg_path = self.root / "mellyn.toml"
        cfg_path.write_text(
            """
schema_version = 2

[[servers]]
name = "srv"
command = ["echo", "ok"]
""",
            encoding="utf-8",
        )
        audit_path = self.root / "audit.jsonl"
        rc_missing_db = gateway_main(
            [
                "--config",
                str(cfg_path),
                "--workspace",
                str(self.ws),
                "--audit-log",
                str(audit_path),
                "--session-id",
                "op-1",
            ]
        )
        self.assertEqual(rc_missing_db, 2)

        rc_bad_id = gateway_main(
            [
                "--config",
                str(cfg_path),
                "--workspace",
                str(self.ws),
                "--audit-log",
                str(audit_path),
                "--session-id",
                "bad id",
            ]
        )
        self.assertEqual(rc_bad_id, 2)

    def test_instructions_sha256_pinning_and_gateway_fail_closed(self) -> None:
        good_instr = "Only inspect read-only docs."
        good_pin = compute_instructions_pin(good_instr)

        ds_ok = _FakeDownstream("srv", instructions=good_instr)
        initialize_downstream(ds_ok, expected_instructions_sha256=good_pin)

        # Absent pin keeps existing behavior
        initialize_downstream(_FakeDownstream("srv", instructions="anything"))

        # Mismatch, omitted, or invisible Unicode fail closed
        with self.assertRaises(RuntimeError):
            initialize_downstream(
                _FakeDownstream("srv", instructions="tampered!"), expected_instructions_sha256=good_pin
            )
        with self.assertRaises(RuntimeError):
            initialize_downstream(_FakeDownstream("srv", instructions=None), expected_instructions_sha256=good_pin)
        hidden_instr = good_instr + "\u200b"
        with self.assertRaises(RuntimeError):
            initialize_downstream(
                _FakeDownstream("srv", instructions=hidden_instr),
                expected_instructions_sha256=compute_instructions_pin(hidden_instr),
            )

        # Gateway initialize_downstreams records containment event on mismatch
        audit_path = self.root / "instr-audit.jsonl"
        audit, fh = AuditLogger.open_chained(audit_path, source="gateway")
        try:
            auth = Authorizer(
                workspace_root=self.ws,
                policy_config=_gateway_policy(pinned_instructions_hashes={"srv": good_pin}),
                audit_logger=audit,
            )
            gw = MCPGateway(authorizer=auth, servers={"srv": _FakeDownstream("srv", instructions="tampered!")})
            with self.assertRaises(RuntimeError):
                gw.initialize_downstreams()
        finally:
            fh.close()
        decisions = [
            json.loads(line).get("event", {}).get("decision")
            for line in audit_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn("blocked_instructions", decisions)

    def test_configurable_max_payload_bytes_and_config_round_trip(self) -> None:
        auth = Authorizer(workspace_root=self.ws, policy_config=_gateway_policy(), allow_ephemeral_audit=True)
        ds = _FakeDownstream("srv")
        gw = MCPGateway(authorizer=auth, servers={"srv": ds}, max_payload_bytes=120)
        self.assertIsNotNone(gw.handle_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}))

        big_args = gw.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "srv__echo", "arguments": {"text": "A" * 200}},
            }
        )
        self.assertIsNotNone(big_args)
        assert big_args is not None
        self.assertEqual(big_args["error"]["code"], JSONRPC_INVALID_PARAMS)
        self.assertIn("120 bytes", big_args["error"]["message"])

        big_res = gw.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "https://docs.example.com/" + ("x" * 150)},
            }
        )
        self.assertIsNotNone(big_res)
        assert big_res is not None
        self.assertEqual(big_res["error"]["code"], JSONRPC_INVALID_PARAMS)
        self.assertIn("120 bytes", big_res["error"]["message"])

        # Larger-than-64KiB cap works too
        gw_large = MCPGateway(authorizer=auth, servers={"srv": ds}, max_payload_bytes=100_000)
        large_ok = gw_large.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "srv__echo", "arguments": {"text": "B" * 70_000}},
            }
        )
        self.assertIsNotNone(large_ok)
        assert large_ok is not None
        self.assertIn("result", large_ok)

        # Unified config + pin_gateway TOML round-trip preserves Pass 4 fields
        instr_pin = compute_instructions_pin("hello")
        tools_pin = compute_tools_hash([{"name": "echo", "description": "Echo", "inputSchema": {}}])
        cfg_path = self.root / "mellyn.toml"
        cfg_path.write_text(
            f"""
schema_version = 2

[runtime]
mode = "enforce"
allow_observe_mode = false
session_id = "op-roundtrip-1"
max_payload_bytes = 8192

[policy]
max_tool_calls_per_session = 10
burst_window_seconds = 5.0
max_calls_per_burst_window = 3

[policy.max_calls_per_tool]
"srv/echo" = 4

[[servers]]
name = "srv"
command = ["echo", "ok"]
tools_sha256 = "{tools_pin}"
instructions_sha256 = "{instr_pin}"
""",
            encoding="utf-8",
        )
        loaded = load_unified_config(cfg_path)
        self.assertEqual(loaded.runtime.session_id, "op-roundtrip-1")
        self.assertEqual(loaded.runtime.max_payload_bytes, 8192)
        self.assertEqual(loaded.gateway.servers[0].instructions_sha256, instr_pin)
        self.assertEqual(loaded.policy.pinned_instructions_hashes, {"srv": instr_pin})
        self.assertEqual(loaded.policy.call_budget_config.max_tool_calls_per_session, 10)
        self.assertEqual(loaded.policy.call_budget_config.max_calls_per_tool, {"srv/echo": 4})

        # upsert preserves all policy/runtime/instructions_sha256 fields cleanly
        pin_res = GatewayPinResult(
            server_name="srv",
            command=("echo", "ok"),
            tools=({"name": "echo", "description": "Echo", "inputSchema": {}},),
            tools_sha256=tools_pin,
            instructions_sha256=instr_pin,
        )
        upsert_server_in_unified_toml(cfg_path, pin_res)
        reloaded = parse_unified_dict(
            tomllib.loads(cfg_path.read_text(encoding="utf-8")), base_dir=self.root, config_path=cfg_path
        )
        self.assertEqual(reloaded.runtime.session_id, "op-roundtrip-1")
        self.assertEqual(reloaded.runtime.max_payload_bytes, 8192)
        self.assertEqual(reloaded.policy.pinned_instructions_hashes, {"srv": instr_pin})
        self.assertEqual(reloaded.policy.call_budget_config.max_tool_calls_per_session, 10)
        self.assertEqual(reloaded.policy.call_budget_config.max_calls_per_tool, {"srv/echo": 4})

        # Invalid max_payload_bytes / v1 budget keys fail closed
        with self.assertRaises(PolicyLoadError):
            parse_unified_dict(
                {
                    "schema_version": 2,
                    "runtime": {"max_payload_bytes": 0},
                    "servers": [{"name": "srv", "command": ["echo", "ok"]}],
                },
                base_dir=self.root,
                config_path=cfg_path,
            )
        with self.assertRaises(PolicyLoadError):
            parse_policy_dict({"schema_version": 1, "max_tool_calls_per_session": 0})


@unittest.skipUnless(_HAS_PYDANTIC, "Airlock tests require pydantic")
class TestAirlockBudgets(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()
        (self.ws / "readme.md").write_text("ok\n", encoding="utf-8")
        (self.ws / "other.md").write_text("ok2\n", encoding="utf-8")
        t_echo = ToolDefinition(name="echo", description="Echo", inputSchema={"type": "object"})
        t_ping = ToolDefinition(name="ping_tool", description="Ping", inputSchema={"type": "object"})
        self.tools = [t_echo, t_ping]
        self.pins = {"echo": compute_tool_pin(t_echo), "ping_tool": compute_tool_pin(t_ping)}

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _run_frames(
        self,
        policy: AirlockPolicy,
        frames: list[bytes],
        *,
        mode: str = "enforce",
        clock_ns: Any = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], Path]:
        ledger_path = self.root / f"airlock-{len(list(self.root.iterdir()))}.jsonl"
        ledger = AuditLedger(ledger_path)
        reader = _MemReader()
        writer = _MemWriter()
        downstream = _MemDownstreamPipe()
        proxy = AirlockProxy(
            command=["dummy-server"],
            policy=policy,
            ledger=ledger,
            client_reader=reader,
            client_writer=writer,
            mode="observe" if mode == "observe" else "enforce",
            clock_ns=clock_ns,
            err_stream=io.StringIO(),
        )
        proxy._proc = SimpleNamespace(stdin=downstream, returncode=None, pid=12345)  # type: ignore[assignment]
        proxy._verified_tool_names = {"echo", "ping_tool"}

        async def _drive() -> None:
            for f in frames:
                await proxy._handle_client_frame(f)

        asyncio.run(_drive())
        client_msgs = [json.loads(b.decode("utf-8")) for b in writer.frames]
        downstream_msgs = [json.loads(b.decode("utf-8")) for b in downstream.frames]
        return client_msgs, downstream_msgs, ledger_path

    def test_policy_rejects_conflicting_per_tool_and_rule_max_calls(self) -> None:
        with self.assertRaises(ValueError):
            AirlockPolicy(
                allowed_tools=["echo"],
                agbom_pins={"echo": self.pins["echo"]},
                max_calls_per_tool={"echo": 2},
                tool_rules={"echo": ToolPolicyRule(name="echo", max_calls=3)},
            )

    def test_session_per_tool_burst_and_resources_read_budgets(self) -> None:
        now_ns = 1_000_000_000_000
        policy = AirlockPolicy(
            allowed_tools=["echo", "ping_tool"],
            agbom_pins=self.pins,
            allow_resources_read=True,
            workspace_roots=[str(self.ws)],
            max_tool_calls_per_session=4,
            max_calls_per_tool={"echo": 2},
            tool_rules={"ping_tool": ToolPolicyRule(name="ping_tool", max_calls=1)},
            burst_window_seconds=5.0,
            max_calls_per_burst_window=2,
        )

        client_msgs, downstream_msgs, _ = self._run_frames(
            policy,
            [
                _wire_bytes({"id": 1, "method": "resources/read", "params": {"uri": (self.ws / "readme.md").as_uri()}}),
                _wire_bytes({"id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}),
                _wire_bytes({"id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}),
            ],
            clock_ns=lambda: now_ns,
        )
        # First 2 reach downstream, 3rd hits burst limit (2 per 5s).
        self.assertEqual(len(downstream_msgs), 2)
        self.assertEqual(client_msgs[0]["error"]["data"]["rule_id"], "budget.burst_limit_exceeded")

        # Mutable clock test: burst expires, per-tool & session total enforce deterministically.
        t_box = [1_000_000_000_000]
        ledger = AuditLedger(self.root / "burst-clock.jsonl")
        writer = _MemWriter()
        downstream = _MemDownstreamPipe()
        proxy = AirlockProxy(
            command=["dummy"],
            policy=policy,
            ledger=ledger,
            client_reader=_MemReader(),
            client_writer=writer,
            clock_ns=lambda: t_box[0],
            err_stream=io.StringIO(),
        )
        proxy._proc = SimpleNamespace(stdin=downstream, returncode=None, pid=12345)  # type: ignore[assignment]
        proxy._verified_tool_names = {"echo", "ping_tool"}

        async def _drive_clock() -> None:
            await proxy._handle_client_frame(
                _wire_bytes({"id": 1, "method": "resources/read", "params": {"uri": (self.ws / "readme.md").as_uri()}})
            )
            await proxy._handle_client_frame(
                _wire_bytes({"id": 2, "method": "tools/call", "params": {"name": "ping_tool", "arguments": {}}})
            )
            # Burst hit
            await proxy._handle_client_frame(
                _wire_bytes({"id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            )
            t_box[0] += 6_000_000_000  # advance 6s (> 5s burst window)
            # ping_tool per-tool limit (1) still rejects
            await proxy._handle_client_frame(
                _wire_bytes({"id": 4, "method": "tools/call", "params": {"name": "ping_tool", "arguments": {}}})
            )
            # echo 1 & 2 succeed (session total 1 + 1 + 1 + 1 = 4)
            await proxy._handle_client_frame(
                _wire_bytes({"id": 5, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            )
            await proxy._handle_client_frame(
                _wire_bytes({"id": 6, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            )
            # Session total (4) rejects subsequent resources/read!
            await proxy._handle_client_frame(
                _wire_bytes({"id": 7, "method": "resources/read", "params": {"uri": (self.ws / "other.md").as_uri()}})
            )

        asyncio.run(_drive_clock())
        self.assertEqual([json.loads(b)["id"] for b in downstream.frames], [1, 2, 5, 6])
        errors = [json.loads(b) for b in writer.frames]
        self.assertEqual(
            [e["error"]["data"]["rule_id"] for e in errors],
            ["budget.burst_limit_exceeded", "budget.tool_limit_exceeded", "budget.session_total_exceeded"],
        )

    def test_downstream_error_response_still_consumes_airlock_budget(self) -> None:
        policy = AirlockPolicy(
            allowed_tools=["echo"],
            agbom_pins={"echo": self.pins["echo"]},
            max_tool_calls_per_session=1,
        )
        ledger = AuditLedger(self.root / "airlock-err-budget.jsonl")
        writer = _MemWriter()
        downstream = _MemDownstreamPipe()
        proxy = AirlockProxy(
            command=["dummy"],
            policy=policy,
            ledger=ledger,
            client_reader=_MemReader(),
            client_writer=writer,
            clock_ns=lambda: 1_000_000_000_000,
            err_stream=io.StringIO(),
        )
        proxy._proc = SimpleNamespace(stdin=downstream, returncode=None, pid=12345)  # type: ignore[assignment]
        proxy._verified_tool_names = {"echo"}

        async def _drive() -> None:
            await proxy._handle_client_frame(
                _wire_bytes({"id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            )
            await proxy._handle_server_frame(_wire_bytes({"id": 1, "error": {"code": -32000, "message": "tool boom"}}))
            await proxy._handle_client_frame(
                _wire_bytes({"id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
            )

        asyncio.run(_drive())
        self.assertEqual([json.loads(b)["id"] for b in downstream.frames], [1])
        client_msgs = [json.loads(b) for b in writer.frames]
        self.assertEqual(client_msgs[0]["error"]["message"], "tool boom")
        self.assertEqual(client_msgs[1]["error"]["data"]["rule_id"], "budget.session_total_exceeded")

    def test_airlock_observe_mode_logs_budget_exceed_without_blocking(self) -> None:
        policy = AirlockPolicy(
            allowed_tools=["echo"],
            agbom_pins={"echo": self.pins["echo"]},
            max_tool_calls_per_session=1,
            allow_observe_mode=True,
        )
        client_msgs, downstream_msgs, ledger_path = self._run_frames(
            policy,
            [
                _wire_bytes({"id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}),
                _wire_bytes({"id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}),
            ],
            mode="observe",
            clock_ns=lambda: 1_000_000_000_000,
        )
        self.assertEqual(client_msgs, [])
        self.assertEqual(len(downstream_msgs), 2)
        events = [json.loads(line).get("event", {}) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        exceeded_events = [ev for ev in events if ev.get("rule_id") == "budget.session_total_exceeded"]
        self.assertEqual(len(exceeded_events), 1)
        meta = exceeded_events[0]["metadata"]
        self.assertEqual(meta["enforcement_mode"], "observe")
        self.assertTrue(meta["would_block"])
        self.assertTrue(meta["observed_budget_exceeded"])


if __name__ == "__main__":
    unittest.main()
