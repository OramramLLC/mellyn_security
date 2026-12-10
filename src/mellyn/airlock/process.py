"""
Thin compatibility shim over `mellyn.transport.env` and `mellyn.transport.containment`.

Architectural invariants:
  - Imports ONLY from `mellyn.transport` and stdlib (zero Pydantic, zero `Any`, zero `print`/`sys.stdout`).
"""

from __future__ import annotations

import asyncio
import os
import signal

from mellyn.transport.containment import (
    WindowsJob as _WindowsJob,
)
from mellyn.transport.containment import (
    _linux_parent_death_preexec as _linux_parent_death_preexec,
)
from mellyn.transport.containment import (
    hard_kill_async_subprocess as _transport_hard_kill_async,
)
from mellyn.transport.containment import (
    spawn_contained_async_subprocess as spawn_contained_subprocess,
)
from mellyn.transport.env import (
    build_minimal_subprocess_env as build_minimal_subprocess_env,
)
from mellyn.transport.env import (
    parse_allow_env_keys as parse_allow_env_keys,
)


async def _hard_kill_subprocess(proc: asyncio.subprocess.Process, *, job: _WindowsJob | None = None) -> None:
    """Forcefully terminate `proc` (its Windows job, or its process group via `SIGKILL` on POSIX) and reap it."""
    await _transport_hard_kill_async(
        proc,
        job=job,
        os_module=os,
        sigkill=getattr(signal, "SIGKILL", None),
    )


__all__ = [
    "_WindowsJob",
    "_hard_kill_subprocess",
    "_linux_parent_death_preexec",
    "build_minimal_subprocess_env",
    "parse_allow_env_keys",
    "spawn_contained_subprocess",
]
