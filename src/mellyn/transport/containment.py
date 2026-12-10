"""
OS subprocess containment primitives and thin sync/async spawn adapters.

Strict DAG invariant: imports ONLY Python stdlib (zero Pydantic, zero `Any`, zero `print`).
Provides:
  - Windows `KILL_ON_JOB_CLOSE` Job Objects with `CREATE_SUSPENDED` + handle-based assignment (no PID race).
  - Linux `PR_SET_PDEATHSIG(SIGKILL)` preexec and POSIX process-group isolation (`start_new_session=True`).
  - Dedicated long-lived spawner thread for threaded sync hosts (avoids transient-thread `PR_SET_PDEATHSIG`
    death and multithreaded `preexec_fn` fork races).
  - Thin `spawn_contained_popen` and `spawn_contained_async_subprocess` adapters + reaping helpers.
"""

from __future__ import annotations

import asyncio
import ctypes
import os
import queue
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO

_WIN32_CREATE_SUSPENDED = 0x00000004


if sys.platform == "win32":
    from ctypes import wintypes

    class _BasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64) for name in ("Reads", "Writes", "Other", "ReadBytes", "WriteBytes", "OtherBytes")
        ]

    class _ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimitInformation),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _ThreadEntry32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", ctypes.c_long),
            ("tpDeltaPri", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32)]
    _kernel32.Thread32First.restype = wintypes.BOOL
    _kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32)]
    _kernel32.Thread32Next.restype = wintypes.BOOL
    _kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenThread.restype = wintypes.HANDLE
    _kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    _kernel32.ResumeThread.restype = wintypes.DWORD

    _ntdll = ctypes.WinDLL("ntdll", use_last_error=False)
    _ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    _ntdll.NtResumeProcess.restype = ctypes.c_long


class WindowsJob:
    """
    A Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Every process in the job (the downstream and any
    children it starts) is terminated when the last handle closes, including on unexpected proxy/gateway exit.
    `terminate()` kills the whole tree on AAD or shutdown. Raises `OSError` if the job cannot be created or assigned.
    """

    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            raise OSError("Job Objects exist only on Windows.")
        else:
            handle = _kernel32.CreateJobObjectW(None, None)
            if not handle:
                raise ctypes.WinError(ctypes.get_last_error())
            info = _ExtendedLimitInformation()
            info.BasicLimitInformation.LimitFlags = self._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not _kernel32.SetInformationJobObject(
                handle, self._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info)
            ):
                err = ctypes.WinError(ctypes.get_last_error())
                _kernel32.CloseHandle(handle)
                raise err
            self._handle = int(handle)

    def assign_handle(self, proc_handle: int) -> None:
        """Assign an already-open Win32 process handle (e.g. a suspended child) to this Job Object."""
        if sys.platform != "win32" or self._handle is None:
            raise OSError("Job Object is not open.")
        else:
            if not _kernel32.AssignProcessToJobObject(self._handle, proc_handle):
                raise ctypes.WinError(ctypes.get_last_error())

    def assign(self, pid: int) -> None:
        """Open `pid` and assign it to this Job Object."""
        if sys.platform != "win32" or self._handle is None:
            raise OSError("Job Object is not open.")
        else:
            proc_handle = _kernel32.OpenProcess(self._PROCESS_SET_QUOTA | self._PROCESS_TERMINATE, False, pid)
            if not proc_handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                self.assign_handle(int(proc_handle))
            finally:
                _kernel32.CloseHandle(proc_handle)

    def terminate(self) -> None:
        if sys.platform == "win32" and self._handle is not None:
            _kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if sys.platform == "win32" and self._handle is not None:
            _kernel32.CloseHandle(self._handle)
            self._handle = None


def _resume_win32_threads_fallback(pid: int) -> bool:
    if sys.platform == "win32":
        th32cs_snapthread = 0x00000004
        thread_suspend_resume = 0x0002
        invalid_handle = ctypes.c_void_p(-1).value
        snap = _kernel32.CreateToolhelp32Snapshot(th32cs_snapthread, 0)
        if not snap or snap == invalid_handle:
            return False
        resumed = False
        try:
            entry = _ThreadEntry32()
            entry.dwSize = ctypes.sizeof(_ThreadEntry32)
            if _kernel32.Thread32First(snap, ctypes.byref(entry)):
                while True:
                    if entry.th32OwnerProcessID == pid:
                        th = _kernel32.OpenThread(thread_suspend_resume, False, entry.th32ThreadID)
                        if th:
                            try:
                                prev = _kernel32.ResumeThread(th)
                                if prev != 0xFFFFFFFF:
                                    resumed = True
                            finally:
                                _kernel32.CloseHandle(th)
                    if not _kernel32.Thread32Next(snap, ctypes.byref(entry)):
                        break
        finally:
            _kernel32.CloseHandle(snap)
        return resumed
    return False


def _resume_win32_process(proc_handle: int | None, pid: int) -> None:
    if sys.platform == "win32":
        if proc_handle is not None and proc_handle > 0:
            status = _ntdll.NtResumeProcess(proc_handle)
            if status == 0:
                return
        if _resume_win32_threads_fallback(pid):
            return
        raise OSError(f"Failed to resume suspended Win32 child process {pid}.")


def _extract_win32_popen_handle(proc: subprocess.Popen[bytes]) -> int | None:
    raw = getattr(proc, "_handle", None)
    if isinstance(raw, int) and raw > 0:
        return int(raw)
    return None


def _extract_win32_async_handle(proc: asyncio.subprocess.Process) -> int | None:
    transport = getattr(proc, "_transport", None)
    inner_proc = getattr(transport, "_proc", None)
    raw = getattr(inner_proc, "_handle", None)
    if isinstance(raw, int) and raw > 0:
        return int(raw)
    return None


def _linux_parent_death_preexec() -> Callable[[], None] | None:
    """
    On Linux, return a `preexec_fn` that sets `PR_SET_PDEATHSIG(SIGKILL)` in the child so the child is killed
    if the spawning thread or process exits for any reason (including SIGKILL). Returns None elsewhere.
    """
    if not sys.platform.startswith("linux"):
        return None
    try:
        prctl = ctypes.CDLL(None, use_errno=True).prctl
    except (OSError, AttributeError):
        return None
    parent_pid = os.getpid()
    sigkill = int(getattr(signal, "SIGKILL", 9))

    def _set_parent_death_signal() -> None:
        prctl(1, sigkill, 0, 0, 0)  # PR_SET_PDEATHSIG
        if os.getppid() != parent_pid:  # parent died before the signal was armed
            os._exit(1)

    return _set_parent_death_signal


@dataclass
class _SpawnWorkItem[T]:
    fn: Callable[[], T]
    done: threading.Event
    result: T | None = None
    exc: BaseException | None = None


class _DedicatedSpawner:
    """
    Single long-lived daemon thread executing synchronous POSIX child spawns.

    Prevents transient worker threads from triggering `PR_SET_PDEATHSIG` when they exit, and serializes
    `fork()` + `preexec_fn` across concurrent host threads.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queue: queue.Queue[_SpawnWorkItem[object]] = queue.Queue()
        self._thread: threading.Thread | None = None

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                thread = threading.Thread(target=self._run_loop, name="mellyn-process-spawner", daemon=True)
                thread.start()
                self._thread = thread

    def _run_loop(self) -> None:
        while True:
            item = self._queue.get()
            try:
                item.result = item.fn()
            except BaseException as exc:
                item.exc = exc
            finally:
                item.done.set()

    def run[T](self, fn: Callable[[], T]) -> T:
        self._ensure_started()
        if threading.current_thread() is self._thread:
            return fn()
        done = threading.Event()
        holder: list[T] = []
        errors: list[BaseException] = []

        def _invoke() -> object:
            try:
                holder.append(fn())
            except BaseException as exc:
                errors.append(exc)
            return None

        self._queue.put(_SpawnWorkItem(fn=_invoke, done=done))
        done.wait()
        if errors:
            raise errors[0]
        return holder[0]


_SPAWNER = _DedicatedSpawner()


def run_on_spawner_thread[T](fn: Callable[[], T]) -> T:
    """Execute `fn` synchronously on the dedicated long-lived process-spawner thread."""
    return _SPAWNER.run(fn)


def spawn_contained_popen(
    command: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str | None = None,
    stderr: int | IO[str] | IO[bytes] | None = None,
    user: str | int | None = None,
    group: str | int | None = None,
    extra_groups: Sequence[str | int] | None = None,
) -> tuple[subprocess.Popen[bytes], WindowsJob | None]:
    """
    Spawn an untrusted synchronous subprocess under OS child containment:
      - Windows: `CREATE_SUSPENDED` -> direct Job Object handle assignment (`KILL_ON_JOB_CLOSE`) -> resume.
      - POSIX: `start_new_session=True` + Linux `PR_SET_PDEATHSIG(SIGKILL)` on a dedicated spawner thread
        (skipped only when dropping privileges via `user`/`group`, where PID-1 namespace reaping applies).
    """
    if sys.platform == "win32":
        proc = subprocess.Popen(  # noqa: S603 - explicit argv list & isolated env
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            env=dict(env),
            cwd=cwd,
            creationflags=_WIN32_CREATE_SUSPENDED,
        )
        job: WindowsJob | None = None
        try:
            job = WindowsJob()
            handle = _extract_win32_popen_handle(proc)
            if handle is not None:
                job.assign_handle(handle)
            else:
                job.assign(proc.pid)
            _resume_win32_process(handle, proc.pid)
        except OSError:
            if job is not None:
                job.close()
            hard_kill_sync_subprocess(proc, job=None, wait_timeout=2.0)
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            raise
        return proc, job

    drops_privileges = user is not None or group is not None
    preexec = None if drops_privileges else _linux_parent_death_preexec()

    def _spawn_posix() -> subprocess.Popen[bytes]:
        return subprocess.Popen(  # noqa: S603 - explicit argv list & isolated env
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            env=dict(env),
            cwd=cwd,
            start_new_session=True,
            user=user,
            group=group,
            extra_groups=extra_groups,
            preexec_fn=preexec,
        )

    proc = run_on_spawner_thread(_spawn_posix)
    return proc, None


async def spawn_contained_async_subprocess(
    command: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str | None = None,
    stderr: int = asyncio.subprocess.PIPE,
) -> tuple[asyncio.subprocess.Process, WindowsJob | None]:
    """
    Spawn an untrusted async MCP server under OS containment:
      - Windows: `CREATE_SUSPENDED` -> direct Job Object handle assignment -> resume.
      - POSIX: `start_new_session=True` + Linux `PR_SET_PDEATHSIG(SIGKILL)`.
    Fails closed: on setup error, kills the child immediately and re-raises `OSError`.
    """
    if sys.platform == "win32":
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
            env=dict(env),
            cwd=cwd,
            creationflags=_WIN32_CREATE_SUSPENDED,
        )
        job: WindowsJob | None = None
        try:
            job = WindowsJob()
            handle = _extract_win32_async_handle(proc)
            if handle is not None:
                job.assign_handle(handle)
            else:
                job.assign(proc.pid)
            _resume_win32_process(handle, proc.pid)
        except OSError:
            if job is not None:
                job.close()
            await hard_kill_async_subprocess(proc)
            raise
        return proc, job

    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=stderr,
        start_new_session=True,
        env=dict(env),
        cwd=cwd,
        preexec_fn=_linux_parent_death_preexec(),
    )
    return proc, None


def hard_kill_sync_subprocess(
    proc: subprocess.Popen[bytes],
    *,
    job: WindowsJob | None = None,
    wait_timeout: float = 2.0,
    prefer_terminate: bool = False,
) -> None:
    """
    Immediately kill a synchronous contained subprocess and any descendants it started, without hanging on
    `PermissionError` when privileges were dropped.
    """
    try:
        if job is not None:
            job.terminate()
        killed_group = False
        if os.name == "posix" and isinstance(proc.pid, int):
            killpg_fn = getattr(os, "killpg", None)
            sigkill = getattr(signal, "SIGKILL", None)
            if callable(killpg_fn) and isinstance(sigkill, int):
                try:
                    killpg_fn(proc.pid, sigkill)
                    killed_group = True
                except ProcessLookupError:
                    killed_group = True
                except PermissionError:
                    killed_group = True
                except OSError:
                    killed_group = False
        if not killed_group and not isinstance(proc.returncode, int):
            try:
                if prefer_terminate:
                    proc.terminate()
                else:
                    proc.kill()
            except (PermissionError, ProcessLookupError, OSError):
                pass
        if wait_timeout > 0:
            try:
                proc.wait(timeout=wait_timeout)
            except (subprocess.TimeoutExpired, OSError):
                pass
    finally:
        if job is not None:
            job.close()


def terminate_sync_subprocess(
    proc: subprocess.Popen[bytes],
    *,
    job: WindowsJob | None = None,
    grace_timeout: float = 5.0,
    kill_timeout: float = 5.0,
) -> None:
    """
    Gracefully wait for `proc` after EOF, escalate to SIGTERM/terminate, then force-kill if still alive.
    Returns immediately without hanging if signaling fails with `PermissionError` (privilege-dropped PID-1 mode).
    """
    try:
        try:
            proc.wait(timeout=grace_timeout)
            return
        except subprocess.TimeoutExpired:
            pass

        if os.name == "posix" and isinstance(proc.pid, int):
            killpg_fn = getattr(os, "killpg", None)
            sigterm = getattr(signal, "SIGTERM", None)
            if callable(killpg_fn) and isinstance(sigterm, int):
                try:
                    killpg_fn(proc.pid, sigterm)
                    proc.wait(timeout=kill_timeout)
                    return
                except PermissionError:
                    return
                except subprocess.TimeoutExpired:
                    pass
                except OSError:
                    pass
        else:
            try:
                proc.terminate()
                proc.wait(timeout=kill_timeout)
                return
            except PermissionError:
                return
            except subprocess.TimeoutExpired:
                pass
            except OSError:
                pass

        hard_kill_sync_subprocess(proc, job=job, wait_timeout=kill_timeout)
    finally:
        if job is not None:
            job.close()


async def hard_kill_async_subprocess(
    proc: asyncio.subprocess.Process,
    *,
    job: WindowsJob | None = None,
    os_module: object | None = None,
    sigkill: int | None = None,
) -> None:
    """Forcefully terminate `proc` (its Windows job, or its process group via `SIGKILL` on POSIX) and reap it."""
    target_os = os if os_module is None else os_module
    target_sig = getattr(signal, "SIGKILL", None) if sigkill is None else sigkill
    try:
        if job is not None:
            job.terminate()
        killed_group = False
        if getattr(target_os, "name", None) == "posix":
            killpg_fn = getattr(target_os, "killpg", None)
            if callable(killpg_fn) and isinstance(target_sig, int):
                try:
                    killpg_fn(proc.pid, target_sig)
                    killed_group = True
                except ProcessLookupError:
                    killed_group = True
                except PermissionError:
                    killed_group = True
                except OSError:
                    killed_group = False
        if not killed_group and proc.returncode is None:
            try:
                proc.kill()
            except (PermissionError, ProcessLookupError, OSError):
                pass
        await proc.wait()
    finally:
        if job is not None:
            job.close()
