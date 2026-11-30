"""
Stdlib subprocess environment isolation, Windows Job Object / Linux `PR_SET_PDEATHSIG` containment, and reaping.

Architectural invariants:
  - Imports ONLY the Python standard library (zero Pydantic, zero `Any`, zero `print`/`sys.stdout`).
  - Downstream MCP children spawn with an explicit allowlisted `env` dict—never ambient `os.environ`.
"""

from __future__ import annotations

import asyncio
import ctypes
import os
import signal
import sys
from collections.abc import Callable, Mapping, Sequence

_POSIX_DEFAULT_ENV_KEYS: tuple[str, ...] = ("PATH", "LANG", "LC_ALL", "TMPDIR", "TZ")
_WIN32_DEFAULT_ENV_KEYS: tuple[str, ...] = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")


def build_minimal_subprocess_env(
    *,
    allowed_keys: Sequence[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """
    Build an explicit minimal environment dictionary for the downstream MCP server.

    Never copies ambient `os.environ`; only explicitly allowlisted keys (such as `PATH` or `TMPDIR`) are carried over.
    """
    defaults = _WIN32_DEFAULT_ENV_KEYS if sys.platform == "win32" else _POSIX_DEFAULT_ENV_KEYS
    keys = defaults if allowed_keys is None else tuple(allowed_keys)
    env: dict[str, str] = {}
    for key in keys:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if extra_env is not None:
        env.update(extra_env)
    return env


def parse_allow_env_keys(raw_value: str | None) -> tuple[str, ...] | None:
    """Merge comma-separated user `--allow-env` keys onto OS execution defaults cleanly."""
    if raw_value is None:
        return None
    defaults = _WIN32_DEFAULT_ENV_KEYS if sys.platform == "win32" else _POSIX_DEFAULT_ENV_KEYS
    extras = [item.strip() for item in raw_value.split(",") if item.strip()]
    return tuple(dict.fromkeys([*defaults, *extras]))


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


class _WindowsJob:
    """
    A Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Every process in the job (the downstream and the
    children it starts after being assigned) is terminated when the last handle closes, which includes the proxy
    itself being killed. `terminate()` kills the whole tree on AAD. Raises `OSError` if the job cannot be set up.
    """

    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001

    # The Win32 calls sit inside `if sys.platform == "win32":` blocks (not after an early raise) so mypy skips
    # them when it checks the POSIX platforms, where _kernel32 and the ctypes structures are never defined.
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
            self._handle = handle

    def assign(self, pid: int) -> None:
        if sys.platform != "win32" or self._handle is None:
            raise OSError("Job Object is not open.")
        else:
            proc_handle = _kernel32.OpenProcess(self._PROCESS_SET_QUOTA | self._PROCESS_TERMINATE, False, pid)
            if not proc_handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not _kernel32.AssignProcessToJobObject(self._handle, proc_handle):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                _kernel32.CloseHandle(proc_handle)

    def terminate(self) -> None:
        if sys.platform == "win32" and self._handle is not None:
            _kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if sys.platform == "win32" and self._handle is not None:
            _kernel32.CloseHandle(self._handle)
            self._handle = None


def _linux_parent_death_preexec() -> Callable[[], None] | None:
    """
    On Linux, return a `preexec_fn` that sets `PR_SET_PDEATHSIG(SIGKILL)` in the child, so the downstream is killed
    if the proxy dies for any reason (including SIGKILL, which no handler can catch). Returns None elsewhere.

    Note: the signal fires when the *thread* that spawned the child exits; the proxy spawns from its event-loop thread.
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
        if os.getppid() != parent_pid:  # the proxy died before the signal was armed
            os._exit(1)

    return _set_parent_death_signal


async def spawn_contained_subprocess(
    command: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str | None = None,
    stderr: int = asyncio.subprocess.PIPE,
) -> tuple[asyncio.subprocess.Process, _WindowsJob | None]:
    """
    Spawn an untrusted MCP server so it cannot outlive the proxy: its own session/process group (POSIX), the
    parent-death signal (Linux), and a kill-on-close Job Object (Windows). Fails closed: if the Windows job cannot be
    set up, the child is killed and `OSError` is raised. Processes the child starts before it is assigned to the job,
    or that leave the process group with `setsid()` on POSIX, are not covered.
    """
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
    job: _WindowsJob | None = None
    if sys.platform == "win32":
        try:
            job = _WindowsJob()
            job.assign(proc.pid)
        except OSError:
            if job is not None:
                job.close()
            await _hard_kill_subprocess(proc)
            raise
    return proc, job


async def _hard_kill_subprocess(proc: asyncio.subprocess.Process, *, job: _WindowsJob | None = None) -> None:
    """Forcefully terminate `proc` (its Windows job, or its process group via `SIGKILL` on POSIX) and reap it."""
    if job is not None:
        job.terminate()
    killed_group = False
    if os.name == "posix":
        killpg_fn = getattr(os, "killpg", None)
        sigkill = getattr(signal, "SIGKILL", None)
        if callable(killpg_fn) and isinstance(sigkill, int):
            try:
                killpg_fn(proc.pid, sigkill)
                killed_group = True
            except ProcessLookupError:
                killed_group = True
            except OSError:
                killed_group = False
    if not killed_group and proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        except OSError:
            pass
    await proc.wait()
