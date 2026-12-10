"""
Bounded async and sync newline-delimited JSON-RPC framing helpers.

Strict DAG invariant: imports ONLY Python stdlib (zero Pydantic, zero `Any`, zero `print`).
"""

from __future__ import annotations

import asyncio
import io
import os
import threading
from collections import deque
from collections.abc import Iterator
from typing import IO, BinaryIO, Protocol, TextIO, runtime_checkable

DEFAULT_CLI_STDIN_READ_CHUNK_BYTES = 4096
DEFAULT_CLI_STDIN_READAHEAD_BYTES = 65_536
DEFAULT_MAX_LINE_BYTES = 1024 * 1024

type RpcId = int | str


class AsyncByteReader(Protocol):
    """Minimal async byte-stream protocol satisfied by `asyncio.StreamReader` and `BoundedStdinReader`."""

    async def read(self, n: int = -1) -> bytes: ...


class ClientWriter(Protocol):
    """Minimal async writer protocol satisfied by `asyncio.StreamWriter` and in-memory stdio harnesses."""

    def write(self, data: bytes) -> None: ...

    async def drain(self) -> None: ...


@runtime_checkable
class _HasBufferedStream(Protocol):
    @property
    def buffer(self) -> IO[bytes]: ...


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


def iter_bounded_frames(
    stream: IO[bytes] | TextIO, *, max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
) -> Iterator[tuple[bytes | None, bool]]:
    """
    Yield `(frame_bytes, oversized)` from a newline-delimited stream without unbounded buffering.

    Reads bounded chunks (`min(65536, max_line_bytes + 2)`), measures limits strictly in UTF-8 bytes
    (never Unicode codepoints), and drains any oversized frame through its `\\n` delimiter while
    discarding excess bytes immediately. Empty/whitespace-only frames within the limit are skipped.
    """
    if max_line_bytes <= 0:
        raise ValueError("max_line_bytes must be positive.")
    chunk_limit = min(65536, max_line_bytes + 2)

    raw_source: IO[bytes] | TextIO
    is_bytes: bool
    if isinstance(stream, _HasBufferedStream):
        raw_source = stream.buffer
        is_bytes = True
    else:
        raw_source = stream
        is_bytes = isinstance(stream, io.RawIOBase | io.BufferedIOBase)

    while True:
        buf = bytearray()
        oversized = False
        got_any = False
        while True:
            piece = raw_source.readline(chunk_limit)
            if not piece:
                break
            got_any = True
            if is_bytes and isinstance(piece, bytes):
                chunk_bytes = piece
            elif isinstance(piece, bytes):
                chunk_bytes = piece
            else:
                chunk_bytes = piece.encode("utf-8", errors="surrogatepass")
            ended = chunk_bytes.endswith(b"\n")
            if not oversized:
                if len(buf) + len(chunk_bytes) > max_line_bytes + 2:
                    oversized = True
                    buf.clear()
                else:
                    buf.extend(chunk_bytes)
            if ended:
                break
        if not got_any:
            return
        if oversized:
            yield None, True
            continue
        payload = bytes(buf).rstrip(b"\r\n")
        if len(payload) > max_line_bytes:
            yield None, True
            continue
        stripped = payload.strip()
        if not stripped:
            continue
        yield stripped, False
