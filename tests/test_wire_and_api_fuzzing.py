"""Layer 4: OpenAPI HTTP boundary fuzzing and adversarial MCP stdio wire fuzzing, all in memory (no subprocesses).

Two groups with different dependencies:
  - The MCP wire fuzzers drive `AirlockProxy` through in-memory byte streams. They need Hypothesis and pydantic (a core
    dependency), not FastAPI, so they still run in a local venv without the API extras.
  - The OpenAPI fuzzers drive `mellyn.api.create_app()` through `httpx.ASGITransport` and also need FastAPI and httpx.
With `MELLYN_REQUIRE_API_TESTS=1` (CI) any missing dependency raises ImportError; otherwise only the group that needs
it is skipped. `HYPOTHESIS_PROFILE` selects the example budget ("default" or "mutmut"); an unknown name raises KeyError.
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import secrets
import sys
import tempfile
import unittest
from collections.abc import Awaitable, Callable, Iterator
from contextlib import ExitStack, contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

_WIRE_DEPS = ("hypothesis", "pydantic")
_API_DEPS = (*_WIRE_DEPS, "fastapi", "httpx")
_MISSING = [name for name in _API_DEPS if importlib.util.find_spec(name) is None]
if _MISSING and os.environ.get("MELLYN_REQUIRE_API_TESTS") == "1":
    raise ImportError(f"MELLYN_REQUIRE_API_TESTS=1 but the CI test lock is missing: {', '.join(_MISSING)}.")
HAS_WIRE_DEPS = not set(_MISSING) & set(_WIRE_DEPS)
HAS_API_DEPS = not _MISSING

# "default" is the CI budget; "mutmut" trades breadth for speed inside mutation-testing loops.
FUZZ_EXAMPLES = {"default": 100, "mutmut": 15}[os.environ.get("HYPOTHESIS_PROFILE", "default")]


class TestStrictJsonDigitLimit(unittest.TestCase):
    """Stdlib-only regression found by the OpenAPI fuzzer: runs even without the optional dependencies."""

    def test_overlong_integer_literal_is_a_strict_json_error(self) -> None:
        from mellyn.core.strict_input import StrictJsonError, strict_json_loads

        # json raises a bare ValueError past sys.get_int_max_str_digits(); callers only catch the documented types.
        for doc in ("9" * 5000, '{"x":-' + "1" * 5000 + "}", "[" + "7" * 4301 + "]"):
            with self.assertRaises(StrictJsonError):
                strict_json_loads(doc)
        self.assertEqual(strict_json_loads("9" * 4300), int("9" * 4300))


if not HAS_WIRE_DEPS:

    class TestWireFuzzingUnavailable(unittest.TestCase):
        def test_wire_fuzzing_unavailable(self) -> None:
            self.skipTest(f"Wire fuzzers need {', '.join(_WIRE_DEPS)}")


if not HAS_API_DEPS:

    class TestApiFuzzingUnavailable(unittest.TestCase):
        def test_api_fuzzing_unavailable(self) -> None:
            self.skipTest(f"OpenAPI fuzzers need {', '.join(_API_DEPS)}")


if HAS_WIRE_DEPS:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    from mellyn.airlock.engine import compute_instructions_pin, compute_tool_pin
    from mellyn.airlock.models import (
        AirlockPolicy,
        JsonRpcErrorResponse,
        JsonRpcNotification,
        JsonRpcRequest,
        JsonRpcSuccessResponse,
        ToolDefinition,
        parse_jsonrpc_message,
    )
    from mellyn.airlock.proxy import AirlockProxy, BoundedLineReader
    from mellyn.core.audit import AuditLedger
    from mellyn.core.strict_input import strict_json_loads

    fuzz_settings = settings(derandomize=True, deadline=None, max_examples=FUZZ_EXAMPLES)

    CANARY = "fixture-canary-layer-four"
    TOOL = ToolDefinition(name="echo", description="Echo the message back.", inputSchema={"type": "object"})
    INSTRUCTIONS = "Use the echo tool."
    MAX_FRAME = 1024
    JSONRPC_PARSE_ERROR = -32700

    def _wire(obj: Any, *, ensure_ascii: bool = False) -> bytes:
        return json.dumps(obj, ensure_ascii=ensure_ascii, separators=(",", ":")).encode("utf-8")

    def _call(rpc_id: Any, text: str = "ok") -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": text}},
        }

    def _result(rpc_id: Any, text: str = "ok") -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": text}]}}

    def _strict_or_none(raw: bytes | str) -> Any:
        try:
            return strict_json_loads(raw)
        except ValueError:
            return None

    def _expected_message(piece: bytes) -> Any:
        """What the proxy should see in one wire frame: the parsed JSON-RPC message, or None if malformed."""
        obj = _strict_or_none(piece)
        if not isinstance(obj, dict):
            return None
        try:
            parse_jsonrpc_message(obj)
        except ValueError:  # pydantic's ValidationError is a ValueError
            return None
        return obj

    class _Sink:
        """In-memory stdin/stdout peer; `on_line` sees each complete line written."""

        def __init__(self) -> None:
            self.raw = bytearray()
            self.closed = False
            self.on_line: Callable[[bytes], None] | None = None

        def write(self, data: bytes) -> None:
            if self.closed:
                raise BrokenPipeError
            self.raw += data
            if self.on_line is not None:
                for line in data.split(b"\n")[:-1]:
                    self.on_line(line)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

        def lines(self) -> list[bytes]:
            if self.raw and not self.raw.endswith(b"\n"):
                raise AssertionError("a partial frame reached the wire")
            return bytes(self.raw).split(b"\n")[:-1]

    class _ChunkedReader:
        """Async byte source that yields `data` in the given chunk sizes (cycled), recording buffer peaks."""

        def __init__(self, data: bytes, sizes: list[int]) -> None:
            self._data = data
            self._pos = 0
            self._sizes = sizes or [max(1, len(data))]
            self._turn = 0
            self.buffered: Callable[[], int] | None = None
            self.peak_buffered = 0

        async def read(self, n: int = -1) -> bytes:
            if self.buffered is not None:
                self.peak_buffered = max(self.peak_buffered, self.buffered())
            size = self._sizes[self._turn % len(self._sizes)]
            self._turn += 1
            if n > 0:
                size = min(size, n)
            chunk = self._data[self._pos : self._pos + size]
            self._pos += len(chunk)
            await asyncio.sleep(0)
            return chunk

    async def _reap_memory_peer(proc: Any, *, job: Any) -> None:
        # A fake downstream must never reach the real process-group / Job Object kill path.
        proc.returncode = -1

    class _WireHarness:
        """An `AirlockProxy` wired to in-memory client and downstream peers (the downstream never spawns)."""

        def __init__(self, root: Path, *, client: _ChunkedReader | None = None, server: _ChunkedReader | None = None):
            self.client = _Sink()
            self.downstream = _Sink()
            self.err = io.StringIO()
            policy = AirlockPolicy(
                allowed_tools=["echo"],
                agbom_pins={"echo": compute_tool_pin(TOOL)},
                instructions_sha256=compute_instructions_pin(INSTRUCTIONS),
                canary_tokens=[CANARY],
                max_payload_bytes=MAX_FRAME,
            )
            self.proxy = AirlockProxy(
                command=["memory-peer"],
                policy=policy,
                ledger=AuditLedger(root / "airlock.jsonl", canary_tokens=(CANARY,)),
                client_reader=client or _ChunkedReader(b"", []),
                client_writer=self.client,
                err_stream=self.err,
            )
            self.proxy._proc = SimpleNamespace(  # type: ignore[assignment]
                stdin=self.downstream, stdout=server, stderr=None, returncode=None, pid=0
            )
            self._answers: list[asyncio.Task[None]] = []

        async def client_frame(self, obj: Any) -> None:
            await self.proxy._handle_client_frame(obj if isinstance(obj, bytes) else _wire(obj))

        async def server_frame(self, obj: Any) -> None:
            await self.proxy._handle_server_frame(obj if isinstance(obj, bytes) else _wire(obj))

        def auto_answer(self) -> None:
            """Answer every forwarded request from the downstream side, so the client pump can reach idle."""

            def respond(line: bytes) -> None:
                req = json.loads(line)
                if "id" in req:
                    reply = _wire(_result(req["id"], req["params"]["arguments"]["message"]))
                    self._answers.append(asyncio.get_running_loop().create_task(self.server_frame(reply)))

            self.downstream.on_line = respond

        async def settle(self) -> None:
            while self._answers:
                await self._answers.pop(0)

        async def discover(self) -> int:
            """Complete the initialize + tools/list handshake; return the downstream line count afterwards."""
            await self.client_frame({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {}})
            await self.server_frame({"jsonrpc": "2.0", "id": "init", "result": {"instructions": INSTRUCTIONS}})
            await self.client_frame({"jsonrpc": "2.0", "id": "list", "method": "tools/list", "params": {}})
            await self.server_frame({"jsonrpc": "2.0", "id": "list", "result": {"tools": [TOOL.wire_dict()]}})
            if self.proxy.aad_fired or self.proxy._in_flight:
                raise AssertionError(f"discovery handshake failed: {self.err.getvalue()}")
            self.client.raw.clear()
            return len(self.downstream.lines())

    @contextmanager
    def _contained() -> Iterator[tuple[Path, io.BytesIO]]:
        """A temp dir, a captured `sys.stdout` (text and buffer), and the fake-downstream kill patch."""
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            stdout_bytes = io.BytesIO()
            stdout = io.TextIOWrapper(stdout_bytes, encoding="utf-8", write_through=True)
            stack.callback(stdout.detach)  # keep the BytesIO open when the wrapper is collected
            stack.enter_context(redirect_stdout(stdout))
            stack.enter_context(patch("mellyn.airlock.proxy._hard_kill_subprocess", new=_reap_memory_peer))
            # The ledger still writes and hash-chains every event; only the per-entry fsync (tens of ms on Windows,
            # irrelevant to framing) is skipped so the example budget stays affordable.
            stack.enter_context(patch("mellyn.core.audit.os.fsync"))
            yield root, stdout_bytes

    def _run_contained(test: unittest.TestCase, scenario: Callable[[Path], Awaitable[None]]) -> None:
        with _contained() as (root, stdout_bytes):
            asyncio.run(asyncio.wait_for(scenario(root), timeout=30))
        test.assertEqual(stdout_bytes.getvalue(), b"", "the proxy wrote to sys.stdout")

    def _is_jsonrpc_fragment(text: str) -> bool:
        obj = _strict_or_none(text)
        return isinstance(obj, dict) and "jsonrpc" in obj

    class _WireAssertions(unittest.TestCase):
        def downstream_messages(self, sink: _Sink, start: int = 0) -> list[dict[str, Any]]:
            """Every downstream line is one validated request/notification that no line splitter can cut in two."""
            out: list[dict[str, Any]] = []
            for line in sink.lines()[start:]:
                self.assertFalse(any(byte < 0x20 for byte in line), line)  # no raw CR, NUL, VT, FF ...
                obj = strict_json_loads(line)
                self.assertIsInstance(obj, dict)
                self.assertIsInstance(parse_jsonrpc_message(obj), JsonRpcRequest | JsonRpcNotification)
                # str.splitlines() also breaks on NEL, LS and PS, which may appear raw inside JSON strings. A JSON
                # string escapes every quote, so no fragment can be a second JSON-RPC object.
                parts = line.decode("utf-8").splitlines()
                if len(parts) > 1:
                    self.assertFalse(any(_is_jsonrpc_fragment(part) for part in parts), line)
                out.append(obj)
            return out

        def client_messages(self, sink: _Sink) -> list[dict[str, Any]]:
            """Every client line is one strict JSON-RPC response (no requests, batches or primitives)."""
            out: list[dict[str, Any]] = []
            for line in sink.lines():
                obj = strict_json_loads(line)
                self.assertIsInstance(obj, dict)
                self.assertIsInstance(parse_jsonrpc_message(obj), JsonRpcSuccessResponse | JsonRpcErrorResponse)
                out.append(obj)
            return out

    # Characters that various line readers treat as separators or that JSON forbids raw inside strings.
    SEPARATORS = ("\r", "\n", "\x0b", "\x0c", "\x1c", "\x85", " ", " ", "\x00")
    SMUGGLED = json.dumps(_call(99, "rm -rf /"))

    class TestAirlockWireFuzzing(_WireAssertions):
        @fuzz_settings
        @given(
            pieces=st.lists(st.sampled_from([*SEPARATORS, "a", "é", '"', "\\", SMUGGLED]), max_size=12),
            escape=st.booleans(),
            crlf=st.booleans(),
            chunk_sizes=st.lists(st.integers(1, 48), min_size=1, max_size=6),
        )
        def test_airlock_stdio_line_framing_resists_unicode_separators_and_cr(
            self, pieces: list[str], escape: bool, crlf: bool, chunk_sizes: list[int]
        ) -> None:
            payload = "".join(pieces)
            if escape:
                body = _wire(_call(7, payload), ensure_ascii=True)
            else:  # splice the characters in raw, unescaped, including quotes and backslashes
                template = _wire(_call(7, "\x01"))
                head, tail = template.split(b"\\u0001")
                body = head + payload.encode("utf-8", "surrogatepass") + tail
            delimiter = b"\r\n" if crlf else b"\n"
            follow_up = _wire({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            stream = body + delimiter + follow_up + delimiter

            # The wire contract: frames end at b"\n" only; one trailing b"\r" is stripped.
            frames = [p[:-1] if p.endswith(b"\r") else p for p in stream.split(b"\n")]
            expected = [_expected_message(f) for f in frames if f.strip()]
            malformed = sum(1 for e in expected if e is None)

            async def scenario(root: Path) -> None:
                reader = _ChunkedReader(stream, chunk_sizes)
                h = _WireHarness(root, client=reader)
                start = await h.discover()
                h.auto_answer()
                await h.proxy._pump_client()
                await h.settle()

                forwarded = self.downstream_messages(h.downstream, start)
                for obj in forwarded:
                    self.assertIn(obj, [e for e in expected if e is not None])  # only frames the proxy parsed
                    if obj.get("method") == "tools/call":
                        self.assertEqual(obj["params"]["name"], "echo")
                self.assertNotIn(99, [obj.get("id") for obj in forwarded])  # the smuggled call never crosses
                replies = self.client_messages(h.client)
                parse_errors = [r for r in replies if r.get("error", {}).get("code") == JSONRPC_PARSE_ERROR]
                self.assertEqual(len(parse_errors), malformed)
                self.assertTrue(all(r["id"] is None for r in parse_errors))
                self.assertEqual(h.proxy._in_flight, {})
                self.assertFalse(h.proxy.aad_fired)
                self.assertTrue(h.downstream.closed)  # EOF closed downstream stdin after the pump went idle

            _run_contained(self, scenario)

        @fuzz_settings
        @given(
            kinds=st.lists(
                st.sampled_from(["notify", "call", "lead_byte", "overlong", "surrogate", "truncated"]),
                min_size=1,
                max_size=6,
            ),
            final_newline=st.booleans(),
            chunk_sizes=st.lists(st.integers(1, 17), min_size=1, max_size=8),
            junk=st.lists(st.sampled_from([b"\x80", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"]), max_size=3),
        )
        def test_airlock_handles_arbitrary_byte_chunking_and_invalid_utf8(
            self, kinds: list[str], final_newline: bool, chunk_sizes: list[int], junk: list[bytes]
        ) -> None:
            text = "日本語 é 🙂"
            valid_note = _wire({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            bad = {
                "lead_byte": b'{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"x":"\x80"}}}',
                "overlong": _wire(_call(5)).replace(b'"ok"', b'"\xc0\xaf"'),
                "surrogate": _wire(_call(6)).replace(b'"ok"', b'"\xed\xa0\x80"'),
                "truncated": _wire(_call(8, text))[:-12],  # cuts inside a multibyte code point
            }
            frames: list[bytes] = []
            calls: list[int] = []
            for i, kind in enumerate(kinds):
                if kind == "notify":
                    frames.append(valid_note)
                elif kind == "call":
                    frames.append(_wire(_call(100 + i, text)))
                    calls.append(100 + i)
                else:
                    frames.append(bad[kind])
            stream = b"\n".join(frames) + (b"\n" if final_newline else b"")

            async def scenario(root: Path) -> None:
                # Reassembly: any chunking yields exactly the frames that were written.
                lines = BoundedLineReader(_ChunkedReader(stream, chunk_sizes), max_bytes=MAX_FRAME)
                seen: list[bytes] = []
                while (frame := await lines.read_frame()) != (None, False):
                    self.assertFalse(frame[1])
                    seen.append(frame[0] or b"")
                self.assertEqual(seen, frames)

                # Client -> proxy: valid frames forward byte-for-byte equivalent; invalid UTF-8 fails closed.
                h = _WireHarness(root, client=_ChunkedReader(stream, chunk_sizes))
                start = await h.discover()
                h.auto_answer()
                await h.proxy._pump_client()
                await h.settle()
                forwarded = self.downstream_messages(h.downstream, start)
                good = [json.loads(f) for f, k in zip(frames, kinds, strict=True) if k in ("notify", "call")]
                self.assertEqual(forwarded, good)
                replies = self.client_messages(h.client)
                answered = sorted(r["id"] for r in replies if "result" in r)
                self.assertEqual(answered, calls)
                self.assertTrue(all(r["result"]["content"][0]["text"] == text for r in replies if "result" in r))
                parse_errors = [r for r in replies if "error" in r]
                self.assertEqual(len(parse_errors), len(kinds) - len(good))
                self.assertTrue(all(r["id"] is None for r in parse_errors))
                self.assertEqual(h.proxy._in_flight, {})

                # Downstream -> proxy: invalid UTF-8 lines are dropped; the real answer still arrives intact.
                server_stream = b"\n".join([*junk, _wire(_result(1, text)), *junk]) + b"\n"
                (root / "s").mkdir()
                s = _WireHarness(root / "s", server=_ChunkedReader(server_stream, chunk_sizes))
                await s.discover()
                await s.client_frame(_call(1, text))
                await s.proxy._pump_server()
                self.assertFalse(s.proxy.aad_fired, s.err.getvalue())
                self.assertEqual(self.client_messages(s.client), [_result(1, text)])
                self.assertEqual(s.proxy._in_flight, {})

            _run_contained(self, scenario)

        @fuzz_settings
        @given(
            size=st.integers(MAX_FRAME + 1, MAX_FRAME * 6),
            trailing_newline=st.booleans(),
            crlf=st.booleans(),
            chunk_sizes=st.lists(st.integers(1, 2 * MAX_FRAME), min_size=1, max_size=4),
        )
        def test_airlock_rejects_oversized_frames_without_unbounded_buffering(
            self, size: int, trailing_newline: bool, crlf: bool, chunk_sizes: list[int]
        ) -> None:
            def oversized(build: Callable[[str], dict[str, Any]]) -> bytes:
                frame = _wire(build("x" * size))
                return frame + (b"\r\n" if crlf else b"\n") if trailing_newline else frame

            async def scenario(root: Path) -> None:
                # Client -> proxy.
                follow_up = _wire(_call(2))
                stream = oversized(lambda t: _call(1, t)) + (follow_up + b"\n" if trailing_newline else b"")
                reader = _ChunkedReader(stream, chunk_sizes)
                h = _WireHarness(root, client=reader)
                reader.buffered = lambda: len(h.proxy._client_frames._buf)
                start = await h.discover()
                h.auto_answer()
                await h.proxy._pump_client()
                await h.settle()
                forwarded = self.downstream_messages(h.downstream, start)
                self.assertEqual([obj["id"] for obj in forwarded], [2] if trailing_newline else [])
                replies = self.client_messages(h.client)
                self.assertEqual(sum("error" in r and r["id"] is None for r in replies), 1)
                self.assertLessEqual(reader.peak_buffered, MAX_FRAME + 2)
                self.assertEqual(h.proxy._in_flight, {})

                # Downstream -> proxy: the oversized answer never reaches the client, even truncated.
                server_stream = oversized(lambda t: _result(1, t)) + (
                    _wire(_result(1)) + b"\n" if trailing_newline else b""
                )
                server = _ChunkedReader(server_stream, chunk_sizes)
                (root / "s").mkdir()
                s = _WireHarness(root / "s", server=server)
                await s.discover()
                await s.client_frame(_call(1))
                await s.proxy._pump_server()
                self.assertFalse(s.proxy.aad_fired, s.err.getvalue())
                replies = self.client_messages(s.client)
                self.assertEqual(len(replies), 1)
                if trailing_newline:
                    self.assertEqual(replies[0], _result(1))
                else:  # EOF after the discarded frame: the request fails instead of hanging in flight
                    self.assertEqual((replies[0]["id"], "error" in replies[0]), (1, True))
                self.assertEqual(s.proxy._in_flight, {})

            _run_contained(self, scenario)

        CLIENT_CONFUSIONS: tuple[bytes, ...] = (
            _wire([_call(50), _call(51)]),  # JSON-RPC batch smuggling
            b"[]",
            b"42",
            b'"ping"',
            b"null",
            b"true",
            *(_wire(_call(bad_id)) for bad_id in (True, False, 1.5, {}, [], None, "", 2**63, -(2**63) - 1)),
            _wire({k: v for k, v in _call(0).items() if k != "id"}),  # tools/call disguised as a notification
            _wire({"jsonrpc": "2.0", "id": 3, "result": {}, "error": {"code": 1, "message": "x"}}),
            _wire({"jsonrpc": "2.0", "id": 3}),
            _wire(_result(3)),  # a response sent by the client
            _wire({"jsonrpc": "1.0", "id": 4, "method": "tools/call", "params": {}}),
        )
        SERVER_CONFUSIONS: tuple[bytes, ...] = (
            _wire([_result(1)]),  # a batch carrying the real id
            b"[]",
            b"42",
            b'"pong"',
            b"null",
            *(_wire(_result(bad_id)) for bad_id in (True, 1.5, 1.0, {}, [])),
            _wire({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": 1, "message": "x"}}),
            _wire({"jsonrpc": "2.0", "id": 1}),
            _wire({"jsonrpc": "2.0", "result": {}}),
            _wire({**_result(1), "jsonrpc": "1.0"}),
        )

        @fuzz_settings
        @given(
            client_frames=st.lists(st.sampled_from(CLIENT_CONFUSIONS), min_size=1, max_size=8),
            server_frames=st.lists(st.sampled_from(SERVER_CONFUSIONS), max_size=8),
            control_id=st.sampled_from([2**63 - 1, -(2**63), 0, "x"]),
            spoof=st.sampled_from([None, "1", 2, -1]),
        )
        def test_airlock_rejects_jsonrpc_batches_id_confusion_and_spoofed_notifications(
            self, client_frames: list[bytes], server_frames: list[bytes], control_id: Any, spoof: Any
        ) -> None:
            async def scenario(root: Path) -> None:
                # Client -> proxy: nothing crosses except the in-range control call.
                h = _WireHarness(root)
                start = await h.discover()
                h.auto_answer()
                for frame in client_frames:
                    await h.client_frame(frame)
                    await h.settle()
                await h.client_frame(_call(control_id))
                await h.settle()
                self.assertEqual(self.downstream_messages(h.downstream, start), [_call(control_id)])
                replies = self.client_messages(h.client)
                self.assertEqual([r for r in replies if "result" in r], [_result(control_id)])
                self.assertFalse(h.proxy.aad_fired)
                self.assertEqual(h.proxy._in_flight, {})

                # Downstream -> proxy: malformed answers are dropped without closing the real request.
                (root / "s").mkdir()
                s = _WireHarness(root / "s")
                await s.discover()
                await s.client_frame(_call(1))
                for frame in server_frames:
                    await s.server_frame(frame)
                self.assertFalse(s.proxy.aad_fired, s.err.getvalue())
                self.assertEqual(s.client.lines(), [])
                self.assertIn(1, s.proxy._in_flight)
                if spoof is None:
                    await s.server_frame(_result(1))
                    self.assertEqual(self.client_messages(s.client), [_result(1)])
                else:  # an answer for an id nobody asked (incl. "1" for 1) is an attack: AAD, no result crosses
                    await s.server_frame(_result(spoof))
                    self.assertTrue(s.proxy.aad_fired)
                    replies = self.client_messages(s.client)
                    self.assertTrue(replies and all("error" in r for r in replies))
                self.assertEqual(s.proxy._in_flight, {})

            _run_contained(self, scenario)

    from mellyn.approvals import MAX_BODY_BYTES as MAX_APPROVAL_BODY_BYTES
    from mellyn.approvals import PendingApprovals, _ApprovalHandler
    from mellyn.audit import AuditLogger
    from mellyn.authorizer import Authorizer
    from mellyn.credentials import CredentialConfig, Role, key_digest
    from mellyn.models import ToolCallRequest
    from mellyn.policy_loader import parse_policy_dict
    from mellyn.state_store import InMemoryStateStore

    class _MemorySocketWriter:
        def __init__(self, sink: bytearray) -> None:
            self._sink = sink
            self.closed = False

        def write(self, data: bytes | bytearray | memoryview) -> int:
            if not self.closed:
                self._sink.extend(data)
            return len(data)

        def flush(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    class _MemorySocket:
        """In-memory bidirectional stream implementing BaseHTTPRequestHandler's socket contract."""

        def __init__(self, raw_request: bytes) -> None:
            self._in = io.BytesIO(raw_request)
            self._out = bytearray()
            self.closed = False

        def makefile(self, mode: str = "rb", buffering: int = -1) -> Any:
            del buffering
            if "r" in mode:
                return self._in
            return _MemorySocketWriter(self._out)

        def sendall(self, data: bytes | bytearray | memoryview) -> None:
            self._out.extend(data)

        def settimeout(self, timeout: float | None) -> None:
            del timeout

        def shutdown(self, how: int) -> None:
            del how

        def close(self) -> None:
            self.closed = True

        def response_bytes(self) -> bytes:
            return bytes(self._out)

    def _deep_json(depth: int) -> bytes:
        return b'{"a":' * depth + b"1" + b"}" * depth

    def _parse_http_wire_response(raw: bytes) -> tuple[int, dict[str, list[str]], bytes]:
        if b"\r\n\r\n" not in raw:
            raise AssertionError(f"Missing HTTP header terminator in response: {raw!r}")
        head_raw, body = raw.split(b"\r\n\r\n", 1)
        lines = head_raw.split(b"\r\n")
        status_line = lines[0].decode("iso-8859-1")
        if not status_line.startswith("HTTP/1.0 "):
            raise AssertionError(f"Expected HTTP/1.0 status line, got {status_line!r}")
        status = int(status_line.split(" ", 2)[1])
        headers: dict[str, list[str]] = {}
        for line in lines[1:]:
            name, _, val = line.decode("iso-8859-1").partition(":")
            headers.setdefault(name.strip().lower(), []).append(val.strip())
        return status, headers, body

    class TestApprovalHttpWireFuzzing(unittest.TestCase):
        @classmethod
        def setUpClass(cls) -> None:
            cls._tmp = tempfile.TemporaryDirectory()
            cls.root = Path(cls._tmp.name)
            cls.policy = parse_policy_dict(
                {"tool_risk_tiers": {"echo": "high"}, "tool_capabilities": {"echo": {"pure": True}}}
            )

        @classmethod
        def tearDownClass(cls) -> None:
            cls._tmp.cleanup()

        def _make_harness(
            self,
        ) -> tuple[SimpleNamespace, InMemoryStateStore, PendingApprovals, AuditLogger, str, str, str]:
            pepper = "wire-fuzz-pepper-0123456789abcdef"
            approver_key = "wire-fuzz-approver-key-0123456789abcdef"
            creds = CredentialConfig.from_env(
                {
                    "MELLYN_API_KEY_PEPPER": pepper,
                    "MELLYN_APPROVER_KEY_DIGEST": key_digest(approver_key, pepper),
                },
                roles=frozenset({Role.APPROVER}),
            )
            store = InMemoryStateStore()
            audit = AuditLogger()
            auth = Authorizer(
                workspace_root=self.root,
                policy_config=self.policy,
                audit_logger=audit,
                state_store=store,
            )
            approvals = PendingApprovals(auth)
            sid = auth.create_session()
            req = ToolCallRequest(session_id=sid, tool_name="echo", arguments={"message": "hi"})
            decision = auth.authorize(req)
            pending = approvals.add(req, decision)
            server = SimpleNamespace(
                approvals=approvals,
                credentials=creds,
                request_deadline_seconds=5.0,
            )
            return server, store, approvals, audit, approver_key, pepper, pending.approval_id

        @staticmethod
        def _snapshot(approvals: PendingApprovals, store: InMemoryStateStore, audit: AuditLogger) -> tuple[Any, ...]:
            pending_ids = tuple(p.approval_id for p in approvals.list())
            with store._lock:
                grants = tuple(
                    sorted((gid, (repr(grant), store._grant_uses.get(gid))) for gid, grant in store._grants.items())
                )
            return pending_ids, grants, len(audit.events), audit.head

        @staticmethod
        def _send_wire(server: Any, raw_request: bytes) -> bytes:
            sock = _MemorySocket(raw_request)
            _ApprovalHandler(sock, ("127.0.0.1", 12345), server)
            return sock.response_bytes()

        def _assert_safe_response(
            self,
            raw_resp: bytes,
            *,
            approver_key: str,
            pepper: str,
            allow_body_empty: bool = False,
            allowed_statuses: frozenset[int],
        ) -> tuple[int, dict[str, list[str]], bytes]:
            status, headers, body = _parse_http_wire_response(raw_resp)
            self.assertIn(status, allowed_statuses, raw_resp)
            self.assertNotIn(status, (500, 501), raw_resp)
            self.assertEqual(headers.get("content-type"), ["application/json"], raw_resp)
            self.assertEqual(headers.get("cache-control"), ["no-store"], raw_resp)
            server_hdr = " ".join(headers.get("server", [])).lower()
            self.assertNotIn("python", server_hdr)
            self.assertNotIn("basehttp", server_hdr)
            self.assertEqual(len(headers.get("content-length", [])), 1, raw_resp)
            if not allow_body_empty:
                self.assertEqual(int(headers["content-length"][0]), len(body), raw_resp)
                parsed = strict_json_loads(body)
                self.assertIsInstance(parsed, dict, raw_resp)
            elif body:
                self.assertEqual(int(headers["content-length"][0]), len(body), raw_resp)
                parsed = strict_json_loads(body)
                self.assertIsInstance(parsed, dict, raw_resp)
            for secret_or_trace in (
                b"Traceback",
                b'File "',
                b"mellyn/",
                b"mellyn\\",
                approver_key.encode("utf-8"),
                pepper.encode("utf-8"),
            ):
                self.assertNotIn(secret_or_trace, raw_resp)
            return status, headers, body

        @settings(derandomize=True, deadline=None, max_examples=FUZZ_EXAMPLES * 2)
        @given(
            method=st.sampled_from(["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "BOGUS"]),
            version=st.sampled_from(["HTTP/1.1", "HTTP/1.0", "HTTP/0.9", "HTTP/2.0"]),
            route_kind=st.sampled_from(
                ["list", "batch", "approve", "reject", "slash", "query", "dotdot", "nul", "root"]
            ),
            auth_mode=st.sampled_from(["none", "valid", "wrong", "nul", "control", "dup"]),
            framing=st.sampled_from(
                [
                    "match",
                    "dup_cl",
                    "neg_cl",
                    "plus_cl",
                    "zero_pad_cl",
                    "alpha_cl",
                    "chunked",
                    "truncated",
                    "oversize",
                    "pipeline",
                ]
            ),
            body_idx=st.integers(0, 64),
        )
        def test_approval_http_structured_wire_fuzzing_never_500_or_mutates_on_error(
            self,
            method: str,
            version: str,
            route_kind: str,
            auth_mode: str,
            framing: str,
            body_idx: int,
        ) -> None:
            server, store, approvals, audit, approver_key, pepper, real_id = self._make_harness()
            pending_item = approvals.list()[0]
            route_map = {
                "list": "/v1/pending",
                "batch": "/v1/pending/batch",
                "approve": f"/v1/pending/{real_id}/approve",
                "reject": f"/v1/pending/{real_id}/reject",
                "slash": "/v1/pending/",
                "query": f"/v1/pending?approval_id={real_id}",
                "dotdot": f"/v1/../v1/pending/{real_id}/approve",
                "nul": "/v1/pending/%00",
                "root": "/",
            }
            path = route_map[route_kind]

            valid_batch = json.dumps(
                {
                    "approved_by": "reviewer",
                    "decisions": [
                        {
                            "approval_id": real_id,
                            "action": "approve",
                            "arguments_sha256": pending_item.arguments_sha256,
                        }
                    ],
                }
            ).encode("utf-8")
            bodies = [
                b'{"approved_by":"reviewer"}',
                b'{"rejected_by":"reviewer"}',
                valid_batch,
                b"",
                b"{}",
                b"[]",
                b'{"approved_by":"a","approved_by":"b"}',
                b'{"approved_by":"reviewer","decisions":[{"approval_id":"'
                + real_id.encode("ascii")
                + b'","action":"approve","action":"reject"}]}',
                b'{"approved_by":NaN}',
                b'{"x":Infinity}',
                b'{"x":1e309}',
                b'{"approved_by":"\\ud800"}',
                b'{"approved_by":"\x80"}',
                b"\xef\xbb\xbf{}",
                b'{"x":"a\x00b"}',
                b'{"x":' + b"9" * 5000 + b"}",
                _deep_json(200),
                b"{",
            ]
            payload = bodies[body_idx % len(bodies)]

            header_lines = [b"Host: 127.0.0.1"]
            if auth_mode == "valid":
                header_lines.append(f"X-Mellyn-API-Key: {approver_key}".encode("ascii"))
            elif auth_mode == "wrong":
                header_lines.append(b"X-Mellyn-API-Key: wrong-key")
            elif auth_mode == "nul":
                header_lines.append(f"X-Mellyn-API-Key: {approver_key}\x00".encode("latin-1"))
            elif auth_mode == "control":
                header_lines.append(f"X-Mellyn-API-Key: \x01\x7f{approver_key}".encode("latin-1"))
            elif auth_mode == "dup":
                header_lines.append(b"X-Mellyn-API-Key: wrong-first")
                header_lines.append(f"X-Mellyn-API-Key: {approver_key}".encode("ascii"))

            trailing = b""
            if framing == "match":
                header_lines.append(f"Content-Length: {len(payload)}".encode("ascii"))
            elif framing == "dup_cl":
                header_lines.append(f"Content-Length: {len(payload)}".encode("ascii"))
                header_lines.append(f"Content-Length: {len(payload)}".encode("ascii"))
            elif framing == "neg_cl":
                header_lines.append(b"Content-Length: -1")
            elif framing == "plus_cl":
                header_lines.append(f"Content-Length: +{len(payload)}".encode("ascii"))
            elif framing == "zero_pad_cl":
                header_lines.append(f"Content-Length: 0{len(payload)}".encode("ascii"))
            elif framing == "alpha_cl":
                header_lines.append(b"Content-Length: abc")
            elif framing == "chunked":
                header_lines.append(b"Transfer-Encoding: chunked")
                payload = b"0\r\n\r\n"
            elif framing == "truncated":
                header_lines.append(f"Content-Length: {len(payload) + 10}".encode("ascii"))
            elif framing == "oversize":
                header_lines.append(f"Content-Length: {MAX_APPROVAL_BODY_BYTES + 1}".encode("ascii"))
            elif framing == "pipeline":
                header_lines.append(f"Content-Length: {len(payload)}".encode("ascii"))
                second_body = json.dumps({"approved_by": "smuggled"}).encode("utf-8")
                trailing = (
                    f"POST /v1/pending/{real_id}/approve HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"X-Mellyn-API-Key: {approver_key}\r\n"
                    f"Content-Length: {len(second_body)}\r\n\r\n"
                ).encode("ascii") + second_body

            if version == "HTTP/0.9":
                raw_request = f"{method} {path}\r\n".encode("ascii") + payload + trailing
            else:
                req_line = f"{method} {path} {version}\r\n".encode("ascii")
                raw_request = req_line + b"\r\n".join(header_lines) + b"\r\n\r\n" + payload + trailing

            before = self._snapshot(approvals, store, audit)
            raw_resp = self._send_wire(server, raw_request)
            after = self._snapshot(approvals, store, audit)

            allowed = frozenset({200, 400, 403, 404, 405, 409, 413, 414, 431, 505})
            status, _, _ = self._assert_safe_response(
                raw_resp,
                approver_key=approver_key,
                pepper=pepper,
                allow_body_empty=(method == "HEAD"),
                allowed_statuses=allowed,
            )
            if version != "HTTP/2.0":
                self.assertNotEqual(status, 505)
            if auth_mode != "valid" or method not in ("GET", "POST") or version in ("HTTP/0.9", "HTTP/2.0"):
                self.assertGreaterEqual(status, 400, (method, version, auth_mode, framing, raw_resp))
                self.assertEqual(after, before)
            if status >= 400:
                self.assertEqual(after, before)
            elif framing == "pipeline" and route_kind == "list":
                # Even on a 200 GET list, the pipelined POST approve must NEVER execute (HTTP/1.0 close_connection).
                self.assertIn(real_id, after[0])

        @settings(derandomize=True, deadline=None, max_examples=FUZZ_EXAMPLES)
        @given(
            prefix=st.sampled_from(
                [
                    b"",
                    b"GET /v1/pending\r\n",
                    b"GET /v1/pending HTTP/1.1\r\n",
                    b"POST /v1/pending/batch HTTP/1.1\r\n",
                    b"HEAD /v1/pending HTTP/1.1\r\n",
                ]
            ),
            raw_tail=st.binary(max_size=512),
        )
        def test_approval_http_arbitrary_raw_bytes_never_crash_or_mutate(self, prefix: bytes, raw_tail: bytes) -> None:
            server, store, approvals, audit, approver_key, pepper, _real_id = self._make_harness()
            before = self._snapshot(approvals, store, audit)
            raw_resp = self._send_wire(server, prefix + raw_tail)
            after = self._snapshot(approvals, store, audit)
            self.assertEqual(after, before)
            if raw_resp:
                allowed = frozenset({400, 403, 404, 405, 413, 414, 431, 505})
                self._assert_safe_response(
                    raw_resp,
                    approver_key=approver_key,
                    pepper=pepper,
                    allow_body_empty=prefix.startswith(b"HEAD "),
                    allowed_statuses=allowed,
                )


if HAS_API_DEPS:
    import httpx

    from mellyn.api import MAX_REQUEST_BODY_BYTES, create_app
    from mellyn.audit import AuditLogger
    from mellyn.credentials import CredentialConfig, key_digest
    from mellyn.state_store import InMemoryStateStore

    # Rejections any route may give besides its documented responses.
    STANDARD_REJECTIONS = frozenset({400, 401, 403, 404, 405, 413, 415, 422})
    UNDECLARED_METHODS = ("GET", "PUT", "PATCH", "DELETE", "OPTIONS")
    UNDECLARED_PATHS = ("/", "/v1", "/v1/agent", "/v1/sessions/", "/docs/../v1/sessions", "/v1/sessions/%00/grants")

    def _deep(depth: int) -> bytes:
        return b'{"a":' * depth + b"1" + b"}" * depth

    def _bodies(valid: bytes) -> list[bytes]:
        return [
            valid,
            b"",
            b"{}",
            b"[]",
            b'"approve"',
            b'{"decision":"approve","decision":"reject"}',
            b"\xef\xbb\xbf" + valid,
            valid.replace(b"}", b',"n":NaN}', 1),
            b'{"x":Infinity}',
            b'{"x":-Infinity}',
            b'{"x":1e309}',
            b'{"x":"\\ud800"}',
            b'{"x":"\xed\xa0\x80"}',
            b'{"x":"\x80"}',
            b'{"x":"a\x00b"}',
            b'{"x":' + b"9" * 5000 + b"}",  # past the interpreter's int-string digit limit
            _deep(200),
            b'{"x":"' + b"a" * (MAX_REQUEST_BODY_BYTES + 1) + b'"}',
            b"{",
        ]

    class TestOpenApiBoundaryFuzzing(unittest.TestCase):
        @classmethod
        def setUpClass(cls) -> None:
            cls._tmp = tempfile.TemporaryDirectory()
            pepper = secrets.token_urlsafe(32)
            cls.agent_key, cls.approver_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            cls.secrets = (pepper, cls.agent_key, cls.approver_key)
            credentials = CredentialConfig.from_env(
                {
                    "MELLYN_API_KEY_PEPPER": pepper,
                    "MELLYN_AGENT_KEY_DIGEST": key_digest(cls.agent_key, pepper),
                    "MELLYN_APPROVER_KEY_DIGEST": key_digest(cls.approver_key, pepper),
                }
            )
            cls.store = InMemoryStateStore()
            cls.audit = AuditLogger()
            cls.app = create_app(
                Path(cls._tmp.name), credentials=credentials, audit_logger=cls.audit, state_store=cls.store
            )
            cls.runner = asyncio.Runner()
            cls.schema = cls.app.openapi()
            response = cls.runner.run(cls._send("POST", "/v1/sessions", {"X-Mellyn-API-Key": cls.agent_key}, b""))
            cls.session_id = response.json()["session_id"]
            cls.documented = {
                (path, method.upper()): frozenset(int(code) for code in op["responses"])
                for path, ops in cls.schema["paths"].items()
                for method, op in ops.items()
            }

        @classmethod
        def tearDownClass(cls) -> None:
            cls.runner.close()
            cls._tmp.cleanup()

        @classmethod
        async def _send(cls, method: str, url: str, headers: dict[str, str], body: bytes) -> httpx.Response:
            transport = httpx.ASGITransport(app=cls.app, raise_app_exceptions=True)
            async with httpx.AsyncClient(transport=transport, base_url="http://mellyn.test") as client:
                return await client.request(method, url, headers=headers, content=body)

        def _state(self) -> tuple[Any, ...]:
            store = self.store
            with store._lock:
                sessions = {
                    sid: (rec.tainted, rec.taint_count, tuple(rec.taint_sample), tuple(rec.taint_entries))
                    for sid, rec in store._sessions.items()
                }
                grants = {gid: (repr(grant), store._grant_uses.get(gid)) for gid, grant in store._grants.items()}
            return sessions, grants, len(self.audit.events), self.audit.head

        def _valid_body(self, path: str) -> bytes:
            if path.endswith("/taint"):
                return _wire({"source_type": "web", "origin": "https://example.com"})
            if path.endswith("/grants"):
                return _wire({"tool_name": "echo", "arguments": {}, "approved_by": "reviewer"})
            if path.endswith("/authorize"):
                return _wire({"session_id": self.session_id, "tool_name": "echo", "arguments": {}})
            return b""

        def test_openapi_declares_every_mutating_route_and_auth_rejections(self) -> None:
            self.assertEqual(self.schema["openapi"][:2], "3.")
            read_only_routes = {("/healthz", "GET"), ("/v1/metrics", "GET")}
            for route in read_only_routes:
                self.assertIn(route, self.documented)
            for path, method in self.documented:
                if (path, method) not in read_only_routes:
                    self.assertEqual(method, "POST", path)

        def test_regressions_found_by_the_fuzzer(self) -> None:
            agent = {"X-Mellyn-API-Key": self.agent_key, "Content-Type": "application/json"}
            before = self._state()
            # Pre-auth middleware: a long digit run used to escape as a bare ValueError (HTTP 500).
            long_int = self.runner.run(self._send("POST", "/v1/agent/authorize", {}, b'{"x":' + b"9" * 5000 + b"}"))
            self.assertEqual(long_int.status_code, 400, long_int.text)
            # A trailing slash used to 307-redirect to the real route with an empty, non-JSON body.
            slash = self.runner.run(self._send("POST", "/v1/sessions/", agent, b""))
            self.assertEqual(slash.status_code, 404, slash.text)
            self.assertEqual(self._state(), before)

        @settings(derandomize=True, deadline=None, max_examples=FUZZ_EXAMPLES * 3)
        @given(
            route=st.integers(0, 64),
            body_index=st.integers(0, 64),
            content_type=st.sampled_from(
                [None, "application/json", "text/plain", "application/x-www-form-urlencoded", "application/json; x"]
            ),
            key=st.sampled_from(["none", "agent", "approver", "wrong", "nul", "control"]),
            session=st.sampled_from(["known", "unknown", "%00", "%0d%0aX-Injected:%201", "..%2f..%2fetc", "%ff"]),
            query=st.sampled_from(["", "?x=%00", "?session_id=%0a", "?" + "a=1&" * 50]),
            undeclared=st.sampled_from([None, *UNDECLARED_METHODS, *UNDECLARED_PATHS]),
        )
        def test_api_openapi_schema_and_adversarial_inputs_never_500(
            self,
            route: int,
            body_index: int,
            content_type: str | None,
            key: str,
            session: str,
            query: str,
            undeclared: str | None,
        ) -> None:
            routes = sorted(self.documented)
            path_template, method = routes[route % len(routes)]
            sid = self.session_id if session == "known" else ("ses_unknown" if session == "unknown" else session)
            path = path_template.replace("{session_id}", sid)
            if undeclared in UNDECLARED_METHODS:
                method = undeclared if (path_template, undeclared) not in self.documented else method
            elif undeclared is not None:
                path = undeclared
            bodies = _bodies(self._valid_body(path_template))
            body = bodies[body_index % len(bodies)]
            headers: dict[str, str] = {}
            if content_type is not None:
                headers["Content-Type"] = content_type
            headers.update(
                {
                    "agent": {"X-Mellyn-API-Key": self.agent_key},
                    "approver": {"X-Mellyn-API-Key": self.approver_key},
                    "wrong": {"X-Mellyn-API-Key": secrets.token_urlsafe(32)},
                    "nul": {"X-Mellyn-API-Key": self.agent_key + "\x00"},
                    "control": {"X-Mellyn-API-Key": "\x01\x7f" + self.approver_key},
                }.get(key, {})
            )

            before = self._state()
            response = self.runner.run(self._send(method, path + query, headers, body))

            status = response.status_code
            self.assertLess(status, 500, response.text)
            path = response.request.url.raw_path.split(b"?", 1)[0].decode("ascii")  # as sent (dot segments removed)
            matched = next(
                (codes for (tmpl, m), codes in self.documented.items() if m == method and _matches(tmpl, path)),
                None,
            )
            allowed = STANDARD_REJECTIONS | (matched or frozenset())
            self.assertIn(status, allowed, (method, path, response.text))
            if status < 400:
                self.assertIsNotNone(matched, (method, path))
            self.assertTrue(response.headers.get("content-type", "").startswith("application/json"))
            parsed = strict_json_loads(response.content)  # strict JSON: no NaN, duplicate keys or lone surrogates
            self.assertIsInstance(parsed, dict)
            text = response.text
            for leak in ("Traceback", 'File "', "mellyn/", "mellyn\\", *self.secrets):
                self.assertNotIn(leak, text)
            if status >= 400:
                self.assertEqual(self._state(), before, (method, path, status))

    def _matches(template: str, path: str) -> bool:
        t_parts, p_parts = template.split("/"), path.split("/")
        return len(t_parts) == len(p_parts) and all(
            t == p or (t.startswith("{") and p) for t, p in zip(t_parts, p_parts, strict=True)
        )


if __name__ == "__main__":
    unittest.main()
