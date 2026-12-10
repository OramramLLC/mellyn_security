"""Unit and containment tests for stdlib-only `mellyn.transport` and `StdioDownstream` integration (Pass 2)."""

from __future__ import annotations

import asyncio
import ctypes
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn.pin_gateway import GatewayPinError, build_pin_env  # noqa: E402
from mellyn.stdio_downstream import StdioDownstream  # noqa: E402
from mellyn.transport import (  # noqa: E402
    CODE_INJECTION_ENV_NAMES,
    BoundedLineReader,
    BoundedStdinReader,
    WindowsJob,
    build_minimal_subprocess_env,
    downstream_environment,
    hard_kill_async_subprocess,
    hard_kill_sync_subprocess,
    iter_bounded_frames,
    parse_allow_env_keys,
    spawn_contained_async_subprocess,
    spawn_contained_popen,
    terminate_sync_subprocess,
)

_GRANDCHILD_SCRIPT = (
    "import os, subprocess, sys, time\n"
    "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "sys.stdout.write(f'{os.getpid()},{gc.pid}\\n')\n"
    "sys.stdout.flush()\n"
    "time.sleep(60)\n"
)

_MCP_GRANDCHILD_SERVER_SCRIPT = (
    "import json, os, subprocess, sys, time\n"
    "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "for line in sys.stdin:\n"
    "    msg = json.loads(line)\n"
    "    req_id = msg.get('id')\n"
    "    method = msg.get('method')\n"
    "    if method == 'initialize':\n"
    "        resp = {'jsonrpc': '2.0', 'id': req_id, 'result': {\n"
    "            'protocolVersion': '2024-11-05',\n"
    "            'capabilities': {},\n"
    "            'serverInfo': {'name': 'gc-test', 'version': '1.0', 'grandchild_pid': gc.pid},\n"
    "        }}\n"
    "        sys.stdout.write(json.dumps(resp) + '\\n')\n"
    "        sys.stdout.flush()\n"
)


def _pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        synchronize = 0x00100000
        handle = kernel32.OpenProcess(synchronize, False, pid)
        if not handle:
            return False
        try:
            wait_timeout = 0x00000102
            return int(kernel32.WaitForSingleObject(handle, 0)) == wait_timeout
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_pid_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _pid_alive(pid)


class _MemAsyncReader:
    def __init__(self, payload: bytes, chunk_size: int = 7) -> None:
        self._payload = payload
        self._pos = 0
        self._chunk = chunk_size

    async def read(self, n: int = -1) -> bytes:
        if self._pos >= len(self._payload):
            return b""
        step = self._chunk if n < 0 else min(n, self._chunk)
        out = self._payload[self._pos : self._pos + step]
        self._pos += len(out)
        return out


class TestTransportEnvIsolation(unittest.TestCase):
    def test_downstream_and_minimal_env_strip_restricted_vars(self) -> None:
        retired_var = "AE" + "GIS_LEGACY_KEY"
        dirty = {
            "PATH": "/usr/bin",
            "MELLYN_API_KEY_PEPPER": "secret-pepper",
            retired_var: "legacy-secret",
            "MY_OAUTH_SECRET": "oauth-tok",
            "SAFE_CUSTOM_FLAG": "1",
            **{name: "injected" for name in CODE_INJECTION_ENV_NAMES},
        }
        gw_env = downstream_environment(
            dirty,
            secret_names=("MY_OAUTH_SECRET",),
            pass_env=(*CODE_INJECTION_ENV_NAMES, "MELLYN_API_KEY_PEPPER", "SAFE_CUSTOM_FLAG"),
        )
        self.assertEqual(gw_env, {"PATH": "/usr/bin", "SAFE_CUSTOM_FLAG": "1"})

        min_env = build_minimal_subprocess_env(
            allowed_keys=("PATH", "LD_PRELOAD", "PYTHONPATH", "MELLYN_API_KEY_PEPPER", "SAFE_CUSTOM_FLAG"),
            extra_env={"NODE_OPTIONS": "--evil", "APP_MODE": "sandbox"},
            environ=dirty,
            secret_names=("MY_OAUTH_SECRET",),
        )
        self.assertEqual(min_env.get("PATH"), "/usr/bin")
        self.assertEqual(min_env.get("SAFE_CUSTOM_FLAG"), "1")
        self.assertEqual(min_env.get("APP_MODE"), "sandbox")
        self.assertNotIn("LD_PRELOAD", min_env)
        self.assertNotIn("PYTHONPATH", min_env)
        self.assertNotIn("NODE_OPTIONS", min_env)
        self.assertNotIn("MELLYN_API_KEY_PEPPER", min_env)
        self.assertIn("PYTHONUTF8", min_env)

    def test_parse_allow_env_keys_and_build_pin_env_reject_restricted_vars(self) -> None:
        self.assertIn("CUSTOM_OK", parse_allow_env_keys("CUSTOM_OK") or ())
        for bad in ("LD_PRELOAD", "NODE_OPTIONS", "MELLYN_API_KEY_PEPPER", "AE" + "GIS_OLD"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_allow_env_keys(bad)
                with self.assertRaises(GatewayPinError):
                    build_pin_env([bad])


class TestTransportFramingParity(unittest.TestCase):
    def test_sync_and_async_readers_enforce_identical_byte_bounds(self) -> None:
        exact_ok = b'{"jsonrpc":"2.0","id":1}'
        too_big = b'{"pad":"' + b"x" * (len(exact_ok) + 5) + b'"}'
        utf8_big = ("ü" * 16).encode("utf-8")  # 16 chars, 32 UTF-8 bytes
        max_bytes = len(exact_ok)
        stream_bytes = exact_ok + b"\n" + too_big + b"\n" + utf8_big + b"\n" + exact_ok + b"\n"

        sync_frames = list(iter_bounded_frames(io.BytesIO(stream_bytes), max_line_bytes=max_bytes))

        async def _read_all_async() -> list[tuple[bytes | None, bool]]:
            reader = BoundedLineReader(_MemAsyncReader(stream_bytes, chunk_size=5), max_bytes=max_bytes)
            out: list[tuple[bytes | None, bool]] = []
            while True:
                frame, oversized = await reader.read_frame()
                if frame is None and not oversized:
                    break
                out.append((frame, oversized))
            return out

        async_frames = asyncio.run(_read_all_async())
        self.assertEqual(sync_frames, async_frames)
        self.assertEqual(sync_frames, [(exact_ok, False), (None, True), (None, True), (exact_ok, False)])

    def test_bounded_stdin_reader_unblocks_on_close(self) -> None:
        async def _exercise() -> bytes:
            loop = asyncio.get_running_loop()
            reader = BoundedStdinReader(io.BytesIO(b'{"id":1}\n'), loop=loop, max_buffered_bytes=64)
            data = await reader.read()
            reader.close()
            return data

        self.assertEqual(asyncio.run(_exercise()), b'{"id":1}\n')


class TestTransportContainment(unittest.TestCase):
    def test_sync_spawn_and_hard_kill_reap_immediate_grandchild(self) -> None:
        env = build_minimal_subprocess_env()
        proc, job = spawn_contained_popen([sys.executable, "-c", _GRANDCHILD_SCRIPT], env=env)
        try:
            assert proc.stdout is not None
            line = proc.stdout.readline().decode("utf-8").strip()
            child_s, gc_s = line.split(",")
            child_pid, gc_pid = int(child_s), int(gc_s)
            self.assertGreater(child_pid, 0)
            self.assertTrue(_pid_alive(child_pid), f"Child {child_pid} did not start alive")
            self.assertTrue(_pid_alive(gc_pid), f"Grandchild {gc_pid} did not start alive")
        finally:
            hard_kill_sync_subprocess(proc, job=job, wait_timeout=3.0)
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    pipe.close()

        self.assertTrue(_wait_pid_dead(proc.pid), f"Process PID {proc.pid} still alive after hard kill")
        self.assertTrue(_wait_pid_dead(child_pid), f"Child PID {child_pid} escaped containment!")
        self.assertTrue(_wait_pid_dead(gc_pid), f"Grandchild PID {gc_pid} escaped containment!")

    def test_async_spawn_and_hard_kill_reap_immediate_grandchild(self) -> None:
        env = build_minimal_subprocess_env()

        async def _exercise() -> tuple[int, int, int]:
            proc, job = await spawn_contained_async_subprocess([sys.executable, "-c", _GRANDCHILD_SCRIPT], env=env)
            try:
                assert proc.stdout is not None
                raw = await asyncio.wait_for(proc.stdout.readline(), timeout=10.0)
                child_s, gc_s = raw.decode("utf-8").strip().split(",")
                child_pid, gc_pid = int(child_s), int(gc_s)
                self.assertGreater(child_pid, 0)
                self.assertTrue(_pid_alive(child_pid), f"Async child {child_pid} did not start alive")
                self.assertTrue(_pid_alive(gc_pid), f"Async grandchild {gc_pid} did not start alive")
                return proc.pid, child_pid, gc_pid
            finally:
                await hard_kill_async_subprocess(proc, job=job)

        proc_pid, child_pid, gc_pid = asyncio.run(_exercise())
        self.assertTrue(_wait_pid_dead(proc_pid), f"Async process PID {proc_pid} still alive")
        self.assertTrue(_wait_pid_dead(child_pid), f"Async child PID {child_pid} escaped containment!")
        self.assertTrue(_wait_pid_dead(gc_pid), f"Async grandchild PID {gc_pid} escaped containment!")

    def test_stdio_downstream_kill_now_reaps_grandchild(self) -> None:
        server = StdioDownstream(
            "gc-test",
            [sys.executable, "-c", _MCP_GRANDCHILD_SERVER_SCRIPT],
            stderr=subprocess.DEVNULL,
        )
        try:
            init_resp = server.request(
                "initialize",
                {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                timeout=10.0,
            )
            gc_pid = int(init_resp["result"]["serverInfo"]["grandchild_pid"])
            self.assertTrue(_pid_alive(gc_pid))
        finally:
            server.kill_now()

        self.assertTrue(_wait_pid_dead(server.proc.pid), "Gateway StdioDownstream server survived kill_now()")
        self.assertTrue(_wait_pid_dead(gc_pid), "Gateway StdioDownstream grandchild escaped kill_now()!")

    def test_dedicated_spawner_thread_outlives_short_lived_caller_thread(self) -> None:
        env = build_minimal_subprocess_env()
        holder: list[tuple[subprocess.Popen[bytes], WindowsJob | None]] = []

        def _worker() -> None:
            holder.append(spawn_contained_popen([sys.executable, "-c", "import time; time.sleep(60)"], env=env))

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=10.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(holder), 1)
        proc, job = holder[0]
        try:
            time.sleep(0.2)
            self.assertIsNone(proc.poll(), "Child exited prematurely when caller worker thread finished")
        finally:
            hard_kill_sync_subprocess(proc, job=job, wait_timeout=3.0)
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    pipe.close()

    def test_terminate_and_hard_kill_do_not_hang_on_permission_error(self) -> None:
        class _UnkillableProc:
            pid = 999999
            returncode = None

            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0.0)

            def terminate(self) -> None:
                raise PermissionError("privilege drop")

            def kill(self) -> None:
                raise PermissionError("privilege drop")

        proc = _UnkillableProc()
        # Both helpers must return immediately rather than hanging on EPERM.
        terminate_sync_subprocess(proc, job=None, grace_timeout=0.01, kill_timeout=0.01)  # type: ignore[arg-type]
        hard_kill_sync_subprocess(proc, job=None, wait_timeout=0.01)  # type: ignore[arg-type]

    @unittest.skipUnless(sys.platform == "win32", "Windows-only suspended Job failure path")
    def test_windows_suspended_spawn_fails_closed_before_child_runs(self) -> None:
        env = build_minimal_subprocess_env()
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ran.txt"
            child_script = f"from pathlib import Path; Path({str(marker)!r}).write_text('ran', encoding='utf-8')"
            with mock.patch.object(WindowsJob, "assign_handle", side_effect=OSError("job failed")):
                with self.assertRaises(OSError):
                    spawn_contained_popen([sys.executable, "-c", child_script], env=env)
            self.assertFalse(marker.exists(), "Suspended child executed Python code despite Job assignment failure!")


if __name__ == "__main__":
    unittest.main()
