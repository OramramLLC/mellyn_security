"""
Downstream stdio MCP subprocess transport, isolated child environment builder, and bounded inbox.

Builds on `mellyn.gateway_protocol` without importing `mellyn.mcp_gateway`.
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.gateway_config import CODE_INJECTION_ENV_NAMES
from mellyn.gateway_protocol import (
    DEFAULT_MAX_INBOX_BYTES,
    DEFAULT_MAX_INBOX_MESSAGES,
    JSONRPC_METHOD_NOT_FOUND,
    _jsonrpc_error,
    _local_downstream_error,
    _valid_jsonrpc_response,
    _valid_request_id,
    iter_bounded_frames,
)
from mellyn.legacy_env import LEGACY_ENV_PREFIX
from mellyn.models import DOWNSTREAM_TIMEOUT_SECONDS, MAX_LINE_BYTES

_EOF = object()

# Both the current prefix and the retired one: main() refuses to start when old-prefixed variables are set,
# but library callers of downstream_environment() get the same protection.
SECRET_ENV_PREFIXES = ("MELLYN_", LEGACY_ENV_PREFIX)

# Explicit minimal allowlist for downstream MCP child processes (never copy ambient secrets or injectors).
DEFAULT_DOWNSTREAM_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        # Windows: Python, Node.js and npm/npx look these up to find system, program and per-user data
        # directories. They hold paths, not secrets, and Windows children run as the gateway's own user anyway.
        "SYSTEMDRIVE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
    }
)


def downstream_environment(
    environ: Mapping[str, str] | None = None,
    *,
    secret_names: Iterable[str] = (),
    pass_env: Iterable[str] = (),
) -> dict[str, str]:
    """
    Build an isolated environment for downstream MCP servers from an explicit minimal allowlist.

    Only variables in `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST` or explicit `pass_env` opt-ins are forwarded. Every
    `MELLYN_*` variable, legacy-prefixed variable, configured OAuth secret (`secret_names`), and code-injection
    variable (`CODE_INJECTION_ENV_NAMES`, such as LD_PRELOAD or NODE_OPTIONS) is always withheld, even if listed in
    `pass_env`. The config loader rejects those names too; this is the same rule for library callers.
    """
    source = os.environ if environ is None else environ
    allowed = DEFAULT_DOWNSTREAM_ENV_ALLOWLIST | {name.upper() for name in pass_env if name}
    withheld = {name.upper() for name in secret_names} | CODE_INJECTION_ENV_NAMES
    return {
        key: value
        for key, value in source.items()
        if key.upper() in allowed and not key.upper().startswith(SECRET_ENV_PREFIXES) and key.upper() not in withheld
    }


def _resolve_executable(argv0: str, env: Mapping[str, str], launcher_cwd: Path) -> str:
    """
    Resolve `argv[0]` against `launcher_cwd` or trusted `PATH` before changing a child's `cwd` to
    `workspace_root`. Uses `os.path.abspath` (not `Path.resolve()`) so Python venv symlinks keep
    their identity, and prevents bare command names from matching binaries inside `workspace_root`.
    """
    if os.path.isabs(argv0):
        return argv0
    if "/" in argv0 or (os.sep != "/" and os.sep in argv0):
        return os.path.abspath(launcher_cwd / argv0)
    found = shutil.which(argv0, path=env.get("PATH"))
    if found is None:
        raise FileNotFoundError(f"Executable '{argv0}' was not found on PATH.")
    return os.path.abspath(found)


class _BoundedInbox:
    """Thread-safe inbox bounding both queued message count and total queued UTF-8 bytes."""

    def __init__(
        self,
        *,
        max_messages: int = DEFAULT_MAX_INBOX_MESSAGES,
        max_bytes: int = DEFAULT_MAX_INBOX_BYTES,
    ) -> None:
        if max_messages <= 0 or max_bytes <= 0:
            raise ValueError("Inbox capacity limits must be positive.")
        self.max_messages = max_messages
        self.max_bytes = max_bytes
        self._cond = threading.Condition()
        self._items: deque[tuple[Any, int]] = deque()
        self._queued_bytes = 0
        self._eof = False
        self._closed = False

    @property
    def qsize(self) -> int:
        with self._cond:
            return len(self._items)

    @property
    def queued_bytes(self) -> int:
        with self._cond:
            return self._queued_bytes

    def put(self, item: Any, byte_size: int) -> bool:
        size = max(1, byte_size)
        if size > self.max_bytes:
            return False
        with self._cond:
            while not self._closed and (
                len(self._items) >= self.max_messages or self._queued_bytes + size > self.max_bytes
            ):
                self._cond.wait()
            if self._closed:
                return False
            self._items.append((item, size))
            self._queued_bytes += size
            self._cond.notify_all()
            return True

    def mark_eof(self) -> None:
        with self._cond:
            self._eof = True
            self._cond.notify_all()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._eof = True
            self._items.clear()
            self._queued_bytes = 0
            self._cond.notify_all()

    def get(self, *, deadline: float) -> Any:
        with self._cond:
            while not self._items and not self._eof and not self._closed:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise queue.Empty
                self._cond.wait(timeout=remaining)
            if self._items:
                item, size = self._items.popleft()
                self._queued_bytes -= size
                self._cond.notify_all()
                return item
            return _EOF


class StdioDownstream:
    """
    A downstream MCP server launched as a subprocess (argv list, no shell) and spoken to over stdio.

    A reader thread parses bounded byte frames into a bounded `_BoundedInbox`. `request` enforces a single
    overall deadline covering both pipe write/flush and reply wait, closing an unresponsive child if either
    stalls so healthy peer servers continue operating.
    """

    def __init__(
        self,
        name: str,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        launcher_cwd: Path | None = None,
        user: str | int | None = None,
        group: str | int | None = None,
        child_home: str | None = None,
        child_username: str | None = None,
        on_notification: Callable[[str, dict[str, Any]], None] | None = None,
        stderr: int | TextIO | None = None,
        max_line_bytes: int = MAX_LINE_BYTES,
        max_inbox_messages: int = DEFAULT_MAX_INBOX_MESSAGES,
        max_inbox_bytes: int = DEFAULT_MAX_INBOX_BYTES,
        writer: Callable[[bytes], None] | None = None,
        env: Mapping[str, str] | None = None,
        secret_env_names: Iterable[str] = (),
        pass_env: Iterable[str] = (),
    ) -> None:
        if not argv:
            raise ValueError(f"Server '{name}' requires a non-empty command argv.")
        self.name = name
        self.on_notification = on_notification or (lambda _server, _msg: None)
        self._max_line_bytes = max_line_bytes
        self._ids = itertools.count(1)
        self._inbox = _BoundedInbox(max_messages=max_inbox_messages, max_bytes=max_inbox_bytes)
        self._write_lock = threading.Lock()
        self._custom_writer = writer
        self._writer_thread: threading.Thread | None = None
        self._closed = False

        child_env = downstream_environment(env, secret_names=secret_env_names, pass_env=pass_env)
        if child_home is not None:
            child_env["HOME"] = child_home
        if child_username is not None:
            child_env["USER"] = child_username
            child_env["LOGNAME"] = child_username

        resolved_argv = [_resolve_executable(argv[0], child_env, launcher_cwd or Path.cwd()), *argv[1:]]
        drops_privileges = user is not None or group is not None
        # Every keyword is explicit (no **kwargs splat), so tests/test_architecture_invariants.py can prove no
        # spawn ever receives shell= or an inherited environment. None matches Popen's own defaults.
        self.proc = subprocess.Popen(  # noqa: S603 - argv list validated by gateway_config; never a shell
            resolved_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr if stderr is not None else sys.stderr,
            env=child_env,
            cwd=None if cwd is None else str(cwd),
            user=user,
            group=group,
            extra_groups=[] if drops_privileges else None,
        )
        self._reader = threading.Thread(target=self._read_loop, name=f"mcp-{name}-reader", daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        stdout = self.proc.stdout
        if stdout is None:
            self._inbox.mark_eof()
            return
        try:
            for frame, oversized in iter_bounded_frames(stdout, max_line_bytes=self._max_line_bytes):
                if oversized or frame is None:
                    continue
                try:
                    parsed = strict_json_loads(frame)
                except (UnicodeDecodeError, json.JSONDecodeError, StrictJsonError):
                    continue
                self._inbox.put(parsed, len(frame))
        except (OSError, ValueError):
            pass
        finally:
            self._inbox.mark_eof()

    def _raw_write(self, payload: bytes) -> None:
        if self._custom_writer is not None:
            self._custom_writer(payload)
            return
        stdin = self.proc.stdin
        if stdin is None:
            raise BrokenPipeError("stdin closed")
        stdin.write(payload)
        stdin.flush()

    def _abort_unresponsive(self) -> None:
        """Mark this server dead and terminate it without hanging when a request deadline expires."""
        self._closed = True
        self._inbox.close()
        for stop in (self.proc.terminate, self.proc.kill):
            try:
                stop()
                break
            except OSError:
                continue
        writer_stuck = self._writer_thread is not None and self._writer_thread.is_alive()
        if self.proc.stdin is not None and not writer_stuck:
            try:
                self.proc.stdin.close()
            except OSError:
                pass

    def _write_with_deadline(self, message: dict[str, Any], deadline: float) -> tuple[bool, bool]:
        """Return `(wrote_ok, timed_out)`. Counts writing and flushing against `deadline`."""
        if self._closed:
            return False, False
        payload = (json.dumps(message, allow_nan=False) + "\n").encode("utf-8")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            self._abort_unresponsive()
            return False, True
        if not self._write_lock.acquire(timeout=remaining):
            self._abort_unresponsive()
            return False, True
        try:
            if self._closed:
                return False, False
            done = threading.Event()
            errors: list[BaseException] = []

            def _do_write() -> None:
                try:
                    self._raw_write(payload)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    done.set()

            worker = threading.Thread(target=_do_write, name=f"mcp-{self.name}-writer", daemon=True)
            self._writer_thread = worker
            worker.start()
            if not done.wait(timeout=max(0.0, deadline - time.monotonic())):
                self._abort_unresponsive()
                return False, True
            if errors:
                return False, False
            return True, False
        finally:
            self._write_lock.release()

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._write_with_deadline(message, time.monotonic() + min(5.0, DOWNSTREAM_TIMEOUT_SECONDS))

    def request(
        self, method: str, params: dict[str, Any], timeout: float = DOWNSTREAM_TIMEOUT_SECONDS
    ) -> dict[str, Any]:
        req_id = f"mellyn-{next(self._ids)}"
        deadline = time.monotonic() + timeout
        wrote, write_timed_out = self._write_with_deadline(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            deadline,
        )
        if not wrote:
            if write_timed_out:
                return _local_downstream_error(req_id, f"Downstream server '{self.name}' timed out.")
            return _local_downstream_error(req_id, f"Downstream server '{self.name}' is not accepting input.")
        while True:
            # Checked on every message, not only when the inbox is empty: a server that keeps the inbox full
            # (a notification flood faster than the gateway forwards it) must not hold the request open forever.
            if time.monotonic() >= deadline:
                self._abort_unresponsive()
                return _local_downstream_error(req_id, f"Downstream server '{self.name}' timed out.")
            try:
                message = self._inbox.get(deadline=deadline)
            except queue.Empty:
                self._abort_unresponsive()
                return _local_downstream_error(req_id, f"Downstream server '{self.name}' timed out.")
            if message is _EOF:
                return _local_downstream_error(req_id, f"Downstream server '{self.name}' closed.")
            if not isinstance(message, dict):
                continue
            if isinstance(message.get("method"), str):
                if "id" in message:  # server-to-client request (sampling, elicitation, roots): refuse
                    srv_id = message["id"] if _valid_request_id(message["id"]) else None
                    self._write_with_deadline(
                        _jsonrpc_error(srv_id, JSONRPC_METHOD_NOT_FOUND, "Not permitted by gateway."),
                        deadline,
                    )
                else:
                    self.on_notification(self.name, message)
                continue
            if message.get("id") == req_id:
                if not _valid_jsonrpc_response(message):
                    return _local_downstream_error(
                        req_id, f"Downstream server '{self.name}' returned a malformed JSON-RPC response."
                    )
                return message
            # A response to some earlier, timed-out request: drop it.

    def _close_inbox_and_stdin(self) -> None:
        self._closed = True
        inbox = getattr(self, "_inbox", None)
        if inbox is not None:
            inbox.close()
        writer_thread = getattr(self, "_writer_thread", None)
        writer_stuck = writer_thread is not None and writer_thread.is_alive()
        try:
            if self.proc.stdin is not None and not writer_stuck:
                self.proc.stdin.close()
        except OSError:
            pass

    def _join_and_close_reader(self, timeout: float) -> None:
        reader = getattr(self, "_reader", None)
        if reader is None:
            return
        reader.join(timeout=timeout)
        # If the server could not be stopped, the reader thread is still blocked in readline() holding the stream's
        # lock, and close() would wait for it forever. Leave the pipe to the (daemon) reader: the server is killed,
        # and the pipe reaches EOF, when the gateway exits.
        if self.proc.stdout is not None and not reader.is_alive():
            try:
                self.proc.stdout.close()
            except OSError:
                pass

    def close(self) -> None:
        """
        Stop the server: close its stdin (an MCP server exits on EOF), wait, then signal it if it is still running.

        When the server runs as a separate user and the gateway has dropped privileges, signalling is not allowed
        (EPERM). That is expected, not an error: such a gateway runs as PID 1 (see check_privilege_separation), so
        the kernel kills the server when the gateway exits. close() must therefore return, not hang.
        """
        self._close_inbox_and_stdin()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            for stop in (self.proc.terminate, self.proc.kill):
                try:
                    stop()
                except PermissionError:
                    break  # separate user: the kernel kills it when the gateway (PID 1) exits
                except OSError:
                    break
                try:
                    self.proc.wait(timeout=5)
                    break
                except subprocess.TimeoutExpired:
                    continue
        self._join_and_close_reader(5)

    def kill_now(self) -> None:
        """Immediately sever stdin/inbox and terminate the downstream process for AAD containment."""
        self._close_inbox_and_stdin()
        try:
            self.proc.kill()
            self.proc.wait(timeout=2)
        except (PermissionError, OSError, subprocess.TimeoutExpired):
            pass
        self._join_and_close_reader(2)
