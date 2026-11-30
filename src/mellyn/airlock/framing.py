"""
Bounded async stdio JSON-RPC framing, read-ahead stdin reader, and wire helpers for the Airlock proxy.

Architectural invariants:
  - Imports ONLY from `mellyn.core` and `mellyn.airlock.models` (+ stdlib).
  - Zero explicit `Any`, zero `print()` / `sys.stdout` writes.
"""

from __future__ import annotations

import asyncio
import os
import threading
from collections import OrderedDict, deque
from typing import BinaryIO, Protocol

from mellyn.airlock.models import ToolDefinition
from mellyn.core.normalize import JsonObject, JsonValue, exact_json_bytes

DEFAULT_CLI_STDIN_READ_CHUNK_BYTES = 4096
DEFAULT_CLI_STDIN_READAHEAD_BYTES = 65_536

type RpcId = int | str


class AsyncByteReader(Protocol):
    """Minimal async byte-stream protocol satisfied by `asyncio.StreamReader` and `BoundedStdinReader`."""

    async def read(self, n: int = -1) -> bytes: ...


class ClientWriter(Protocol):
    """Minimal async writer protocol satisfied by `asyncio.StreamWriter` and in-memory stdio harnesses."""

    def write(self, data: bytes) -> None: ...

    async def drain(self) -> None: ...


class BoundedLineReader:
    """
    Chunked newline-delimited async reader that enforces `max_bytes` before buffering or JSON decoding.

    Avoids `asyncio.StreamReader.readline()` so an attacker cannot trigger `LimitOverrunError` or unbounded heap growth
    via single-line JSON bombs.
    """

    def __init__(self, reader: AsyncByteReader, *, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive.")
        self._reader = reader
        self._max_bytes = max_bytes
        self._chunk_size = max(64, min(65_536, max_bytes + 2))
        self._buf = bytearray()

    async def read_frame(self) -> tuple[bytes | None, bool]:
        """
        Return `(frame_bytes, oversized)`.

        - `(None, False)` on clean EOF with no pending partial frame.
        - `(None, True)` if a line exceeds `max_bytes` (after draining through its terminating `\\n` or EOF).
        - `(frame_bytes, False)` for a valid frame within `max_bytes` (trailing `\\r` stripped).
        """
        oversized = False
        while True:
            nl_idx = self._buf.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._buf[:nl_idx])
                del self._buf[: nl_idx + 1]
                if oversized:
                    return None, True
                frame = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
                if len(frame) > self._max_bytes:
                    return None, True
                return frame, False

            if not oversized and len(self._buf) > self._max_bytes + 1:
                oversized = True
                self._buf.clear()

            chunk = await self._reader.read(self._chunk_size)
            if not chunk:
                if oversized:
                    return None, True
                if not self._buf:
                    return None, False
                frame = bytes(self._buf[:-1] if self._buf.endswith(b"\r") else self._buf)
                self._buf.clear()
                if len(frame) > self._max_bytes:
                    return None, True
                return frame, False

            if oversized:
                chunk_nl = chunk.find(b"\n")
                if chunk_nl != -1:
                    self._buf.extend(chunk[chunk_nl + 1 :])
                    return None, True
            else:
                self._buf.extend(chunk)


class BoundedStdinReader:
    """
    Async reader bridging blocking binary stdin into an event loop under a fixed read-ahead budget.

    Accounts for all unread bytes across queued chunks (including chunks whose loop wakeup is still pending),
    blocks the producer thread when the budget is full, returns capacity as the consumer takes bytes, and
    wakes any waiting producer immediately on `close()`.
    """

    def __init__(
        self,
        raw_stdin: BinaryIO,
        *,
        loop: asyncio.AbstractEventLoop,
        max_buffered_bytes: int = DEFAULT_CLI_STDIN_READAHEAD_BYTES,
        read_chunk_bytes: int = DEFAULT_CLI_STDIN_READ_CHUNK_BYTES,
    ) -> None:
        if max_buffered_bytes <= 0:
            raise ValueError("max_buffered_bytes must be positive.")
        if read_chunk_bytes <= 0:
            raise ValueError("read_chunk_bytes must be positive.")
        self._raw_stdin = raw_stdin
        self._loop = loop
        self._max_buffered_bytes = max_buffered_bytes
        self._read_chunk_bytes = read_chunk_bytes
        self._cond = threading.Condition()
        self._chunks: deque[bytes] = deque()
        self._buffered_bytes = 0
        self._eof = False
        self._closed = False
        self._data_event = asyncio.Event()
        self._waiting_for_capacity = threading.Event()
        self._thread = threading.Thread(target=self._pump, name="airlock-stdin-pump", daemon=True)
        self._thread.start()

    @property
    def max_buffered_bytes(self) -> int:
        return self._max_buffered_bytes

    @property
    def buffered_bytes(self) -> int:
        with self._cond:
            return self._buffered_bytes

    @property
    def waiting_for_capacity(self) -> threading.Event:
        return self._waiting_for_capacity

    @property
    def thread(self) -> threading.Thread:
        return self._thread

    def _notify_loop(self) -> None:
        try:
            self._loop.call_soon_threadsafe(self._data_event.set)
        except RuntimeError:
            pass

    def _pump(self) -> None:
        # Use raw `os.read(fd, ...)` on real OS descriptors so exiting on AAD while a daemon thread is blocked
        # waiting on an open stdin pipe never races CPython's `BufferedReader` finalizer on Windows.
        fd: int | None = None
        try:
            candidate = self._raw_stdin.fileno()
            if isinstance(candidate, int) and candidate >= 0:
                fd = candidate
        except (AttributeError, OSError, ValueError):
            fd = None

        read1_fn = getattr(self._raw_stdin, "read1", None)

        def _read_chunk(size: int) -> bytes:
            if fd is not None:
                return os.read(fd, size)
            if callable(read1_fn):
                chunk_obj = read1_fn(size)
                return chunk_obj if isinstance(chunk_obj, bytes) else b""
            return self._raw_stdin.read(size)

        try:
            while True:
                with self._cond:
                    while not self._closed and self._buffered_bytes >= self._max_buffered_bytes:
                        self._waiting_for_capacity.set()
                        self._cond.wait()
                    self._waiting_for_capacity.clear()
                    if self._closed:
                        return
                    allowance = min(self._read_chunk_bytes, self._max_buffered_bytes - self._buffered_bytes)

                chunk = _read_chunk(allowance)
                if not chunk:
                    with self._cond:
                        self._eof = True
                    self._notify_loop()
                    return

                with self._cond:
                    if self._closed:
                        return
                    self._chunks.append(chunk)
                    self._buffered_bytes += len(chunk)
                self._notify_loop()
        except (OSError, RuntimeError, ValueError):
            with self._cond:
                self._waiting_for_capacity.clear()
                self._eof = True
            self._notify_loop()

    async def read(self, n: int = -1) -> bytes:
        """Consume up to `n` unread bytes (or the next chunk if `n < 0`), returning read-ahead capacity."""
        if n == 0:
            return b""
        while True:
            with self._cond:
                if self._chunks:
                    if n > 0:
                        head = self._chunks[0]
                        if len(head) <= n:
                            data = self._chunks.popleft()
                        else:
                            data = head[:n]
                            self._chunks[0] = head[n:]
                    else:
                        data = self._chunks.popleft()
                    self._buffered_bytes -= len(data)
                    self._cond.notify_all()
                    return data
                if self._eof or self._closed:
                    return b""
                self._data_event.clear()
            await self._data_event.wait()

    def close(self) -> None:
        """Mark closed, wake any capacity waiter on the producer thread, and unblock waiting consumers."""
        with self._cond:
            self._closed = True
            self._eof = True
            self._waiting_for_capacity.clear()
            self._cond.notify_all()
        self._notify_loop()


def _jsonrpc_error_bytes(
    rpc_id: RpcId | None,
    code: int,
    message: str,
    data: JsonObject | None = None,
) -> bytes:
    err_obj: JsonObject = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    envelope: JsonObject = {"jsonrpc": "2.0", "id": rpc_id, "error": err_obj}
    return exact_json_bytes(envelope) + b"\n"


def _remember[K](bounded: OrderedDict[K, None], key: K, limit: int) -> None:
    """Insert `key` as most recent, evicting the oldest entries beyond `limit`."""
    bounded[key] = None
    bounded.move_to_end(key)
    while len(bounded) > limit:
        bounded.popitem(last=False)


def _parse_tools_list_result(result: JsonValue) -> list[ToolDefinition]:
    if not isinstance(result, dict):
        raise ValueError("tools/list result must be a JSON object.")
    raw_tools = result.get("tools")
    if not isinstance(raw_tools, list):
        raise ValueError("tools/list result must include a 'tools' array.")
    defs: list[ToolDefinition] = []
    seen_names: set[str] = set()
    for item in raw_tools:
        if not isinstance(item, dict):
            raise ValueError("Each tools/list entry must be a JSON object.")
        tool = ToolDefinition.model_validate(item)
        if tool.name in seen_names:
            raise ValueError(f"Duplicate tool definition name '{tool.name}' in tools/list.")
        seen_names.add(tool.name)
        defs.append(tool)
    return defs
