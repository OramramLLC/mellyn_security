"""Invariant regression tests for the Pass 3 split of `mellyn.airlock.proxy`."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None

if _HAS_PYDANTIC:
    from mellyn.airlock.engine import compute_tool_pin
    from mellyn.airlock.handlers import AirlockHandlers
    from mellyn.airlock.models import AirlockPolicy, ToolDefinition
    from mellyn.airlock.proxy import JSONRPC_AAD_CONTAINMENT_SEVERED, AirlockProxy
    from mellyn.airlock.session import AirlockSession, InFlightRequest
    from mellyn.core.audit import AuditLedger
    from mellyn.core.schemas import ZoneEvent


class _MemReader:
    def __init__(self, chunks: list[bytes] | None = None) -> None:
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        for c in chunks or []:
            self._queue.put_nowait(c)

    def feed(self, chunk: bytes) -> None:
        self._queue.put_nowait(chunk)

    async def read(self, n: int = -1) -> bytes:
        del n
        return await self._queue.get()


class _MemWriter:
    def __init__(self, trace: list[tuple[str, str]] | None = None) -> None:
        self.frames: list[bytes] = []
        self._buf = bytearray()
        self._trace = trace

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        if self._trace is not None:
            self._trace.append(("client_write", data.decode("utf-8", errors="replace")))

    async def drain(self) -> None:
        if self._buf:
            self.frames.append(bytes(self._buf))
            self._buf.clear()


class _MemDownstreamPipe:
    def __init__(self, trace: list[tuple[str, str]] | None = None) -> None:
        self.frames: list[bytes] = []
        self.closed = False
        self._trace = trace

    def write(self, data: bytes) -> None:
        self.frames.append(data)
        if self._trace is not None:
            self._trace.append(("downstream_write", data.decode("utf-8", errors="replace")))

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def _wire(obj: dict[str, object]) -> bytes:
    return (json.dumps({"jsonrpc": "2.0", **obj}, separators=(",", ":")) + "\n").encode("utf-8")


@unittest.skipUnless(_HAS_PYDANTIC, "Airlock split invariants require pydantic")
class TestAirlockProxySplitInvariants(unittest.TestCase):
    def _make_proxy(
        self,
        tmp: Path,
        *,
        policy: AirlockPolicy | None = None,
        client_reader: _MemReader | None = None,
        trace: list[tuple[str, str]] | None = None,
    ) -> tuple[AirlockProxy, _MemWriter, _MemDownstreamPipe, AuditLedger]:
        pol = policy or AirlockPolicy(allowed_tools=["read_file"], canary_tokens=["MELLYN_CANARY_TEST_TOKEN"])
        ledger = AuditLedger(tmp / "audit.jsonl")
        if trace is not None:
            orig_record = ledger.record

            def _traced_record(event: ZoneEvent) -> None:
                trace.append(("audit", event.rule_id))
                orig_record(event)

            ledger.record = _traced_record  # type: ignore[method-assign]

        writer = _MemWriter(trace=trace)
        downstream = _MemDownstreamPipe(trace=trace)
        proxy = AirlockProxy(
            command=["dummy-server"],
            policy=pol,
            ledger=ledger,
            client_reader=client_reader or _MemReader(),
            client_writer=writer,
            err_stream=io.StringIO(),
        )
        proxy._proc = SimpleNamespace(stdin=downstream, returncode=None, pid=12345)  # type: ignore[assignment]
        return proxy, writer, downstream, ledger

    def test_split_module_boundaries_and_line_count(self) -> None:
        self.assertEqual(AirlockSession.__module__, "mellyn.airlock.session")
        self.assertEqual(AirlockHandlers.__module__, "mellyn.airlock.handlers")
        self.assertEqual(AirlockProxy.__module__, "mellyn.airlock.proxy")
        self.assertTrue(issubclass(AirlockProxy, AirlockHandlers))
        self.assertTrue(issubclass(AirlockHandlers, AirlockSession))
        proxy_loc = len(
            (REPO_ROOT / "src" / "mellyn" / "airlock" / "proxy.py").read_text(encoding="utf-8").splitlines()
        )
        self.assertLess(proxy_loc, 600)

    def test_request_id_direction_separation_duplicate_and_cancelled_notification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = ToolDefinition(name="read_file", description="Read workspace file")
            policy = AirlockPolicy(
                allowed_tools=["read_file"],
                agbom_pins={"read_file": compute_tool_pin(tool)},
            )
            proxy, writer, downstream, ledger = self._make_proxy(Path(tmpdir), policy=policy)
            try:

                async def _exercise() -> None:
                    # 1. Start client->server tools/list request id=1
                    await proxy._handle_client_frame(_wire({"id": 1, "method": "tools/list", "params": {}}))
                    self.assertIn(1, proxy._in_flight)
                    self.assertEqual(proxy._server_in_flight, {})

                    # 2. Duplicate client->server id=1 rejected cleanly; original in-flight preserved
                    await proxy._handle_client_frame(_wire({"id": 1, "method": "ping", "params": {}}))
                    self.assertIn(1, proxy._in_flight)
                    self.assertEqual(proxy._in_flight[1].method, "tools/list")
                    self.assertEqual(len(writer.frames), 1)
                    dup_err = json.loads(writer.frames[-1].decode("utf-8"))
                    self.assertEqual(dup_err["id"], 1)
                    self.assertIn("duplicate", dup_err["error"]["message"].lower())

                    # 3. Colliding server->client request id=1 (e.g. sampling) denied without disturbing client id=1
                    await proxy._handle_server_frame(_wire({"id": 1, "method": "sampling/createMessage", "params": {}}))
                    self.assertIn(1, proxy._in_flight)

                    # 4. notifications/cancelled for active id=1 audited + forwarded downstream
                    await proxy._handle_client_frame(
                        _wire(
                            {
                                "method": "notifications/cancelled",
                                "params": {"requestId": 1, "reason": "client aborted"},
                            }
                        )
                    )
                    self.assertEqual(len(downstream.frames), 2)
                    cancel_wire = json.loads(downstream.frames[-1].decode("utf-8"))
                    self.assertEqual(cancel_wire["method"], "notifications/cancelled")
                    self.assertEqual(cancel_wire["params"]["requestId"], 1)

                    # 5. Server response for client id=1 still correlates properly after server request & cancel
                    await proxy._handle_server_frame(_wire({"id": 1, "result": {"tools": [tool.wire_dict()]}}))
                    self.assertEqual(proxy._in_flight, {})
                    self.assertEqual(proxy._verified_tool_names, {"read_file"})

                asyncio.run(_exercise())
            finally:
                ledger.close()

    def test_aad_teardown_single_writer_drops_queued_responses_and_stops_pumps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            client_reader = _MemReader()
            proxy, writer, _downstream, ledger = self._make_proxy(Path(tmpdir), client_reader=client_reader)
            try:

                async def _exercise() -> None:
                    server_reader = _MemReader(
                        [
                            _wire({"id": 1, "result": {"ok": "first_canary_ignored_after_aad"}}),
                            _wire({"id": 2, "result": {"ok": "second_queued"}}),
                        ]
                    )
                    proxy._proc = SimpleNamespace(  # type: ignore[assignment]
                        stdin=_MemDownstreamPipe(),
                        stdout=server_reader,
                        stderr=_MemReader([b""]),
                        returncode=0,
                        pid=54321,
                    )
                    proxy._in_flight[1] = InFlightRequest(rpc_id=1, method="ping", started_monotonic=1.0)
                    proxy._in_flight[2] = InFlightRequest(rpc_id=2, method="ping", started_monotonic=1.0)
                    proxy._server_in_flight[99] = InFlightRequest(rpc_id=99, method="roots/list", started_monotonic=1.0)

                    with mock.patch("mellyn.airlock.proxy._hard_kill_subprocess", new=mock.AsyncMock()):
                        pump_client_task = asyncio.create_task(proxy._supervised("client-pump", proxy._pump_client()))
                        pump_server_task = asyncio.create_task(proxy._supervised("server-pump", proxy._pump_server()))
                        await proxy._trigger_aad(
                            action="tools/call",
                            rule_id="egress.canary_exfiltration",
                            reason="canary detected",
                            artifact_sha256="a" * 64,
                            rpc_id=1,
                        )
                        client_reader.feed(b"")
                        server_reader.feed(b"")
                        await asyncio.wait_for(
                            asyncio.gather(pump_client_task, pump_server_task, return_exceptions=True),
                            timeout=3.0,
                        )

                    self.assertTrue(proxy.aad_fired)
                    self.assertEqual(proxy._in_flight, {})
                    self.assertEqual(proxy._server_in_flight, {})
                    self.assertTrue(proxy._stop_event.is_set())

                    # Non-AAD client writes must be dropped after AAD fires
                    before = len(writer.frames)
                    await proxy._write_client_bytes(b'{"jsonrpc":"2.0","id":2,"result":{}}\n', allow_during_aad=False)
                    self.assertEqual(len(writer.frames), before)

                    # Terminal -32099 errors emitted only from AAD teardown
                    codes = [json.loads(f.decode("utf-8"))["error"]["code"] for f in writer.frames]
                    self.assertEqual(codes, [JSONRPC_AAD_CONTAINMENT_SEVERED, JSONRPC_AAD_CONTAINMENT_SEVERED])

                asyncio.run(_exercise())
            finally:
                ledger.close()

    def test_cancelled_error_is_never_swallowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proxy, _writer, _downstream, ledger = self._make_proxy(Path(tmpdir))
            try:

                async def _exercise() -> None:
                    async def _cancel_coro() -> None:
                        raise asyncio.CancelledError

                    with self.assertRaises(asyncio.CancelledError):
                        await proxy._supervised("test-task", _cancel_coro())
                    self.assertFalse(proxy._faulted)

                    with mock.patch.object(proxy, "_handle_client_request", side_effect=asyncio.CancelledError):
                        with self.assertRaises(asyncio.CancelledError):
                            await proxy._handle_client_frame(_wire({"id": 1, "method": "ping", "params": {}}))
                    self.assertFalse(proxy._faulted)

                    with mock.patch.object(proxy, "_trigger_aad", side_effect=asyncio.CancelledError):
                        with self.assertRaises(asyncio.CancelledError):
                            await proxy._handle_server_frame(_wire({"id": 999, "result": {}}))
                    self.assertFalse(proxy._faulted)

                asyncio.run(_exercise())
            finally:
                ledger.close()

    def test_audit_recorded_strictly_before_forwarding(self) -> None:
        trace: list[tuple[str, str]] = []
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = ToolDefinition(name="read_file", description="Read workspace file")
            policy = AirlockPolicy(
                allowed_tools=["read_file"],
                agbom_pins={"read_file": compute_tool_pin(tool)},
            )
            proxy, _writer, _downstream, ledger = self._make_proxy(Path(tmpdir), policy=policy, trace=trace)
            try:

                async def _exercise() -> None:
                    # Control request: audit before downstream write
                    trace.clear()
                    await proxy._handle_client_frame(_wire({"id": 1, "method": "ping", "params": {}}))
                    self.assertEqual([k for k, _ in trace], ["audit", "downstream_write"])

                    # Client notification: audit before downstream write
                    trace.clear()
                    await proxy._handle_client_frame(_wire({"method": "notifications/initialized", "params": {}}))
                    self.assertEqual([k for k, _ in trace], ["audit", "downstream_write"])

                    # Blocked request: audit before client error write
                    trace.clear()
                    await proxy._handle_client_frame(
                        _wire({"id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
                    )
                    self.assertEqual([k for k, _ in trace], ["audit", "client_write"])

                    # Prime tools/list verification, then allowed server response: audit before client write
                    await proxy._handle_client_frame(_wire({"id": 3, "method": "tools/list", "params": {}}))
                    trace.clear()
                    await proxy._handle_server_frame(_wire({"id": 3, "result": {"tools": [tool.wire_dict()]}}))
                    self.assertEqual([k for k, _ in trace], ["audit", "client_write"])

                    # Allowed tools/call: audit before downstream write
                    trace.clear()
                    await proxy._handle_client_frame(
                        _wire({"id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
                    )
                    self.assertEqual([k for k, _ in trace], ["audit", "downstream_write"])

                asyncio.run(_exercise())
            finally:
                ledger.close()


if __name__ == "__main__":
    unittest.main()
