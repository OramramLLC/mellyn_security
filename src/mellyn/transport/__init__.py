"""
Shared stdlib-only MCP subprocess environment, OS containment, and bounded wire framing primitives.

Strict DAG invariant: imports ONLY Python stdlib (zero Pydantic, zero `Any`, zero `print`).
"""

from __future__ import annotations

from mellyn.transport.containment import (
    WindowsJob,
    hard_kill_async_subprocess,
    hard_kill_sync_subprocess,
    run_on_spawner_thread,
    spawn_contained_async_subprocess,
    spawn_contained_popen,
    terminate_sync_subprocess,
)
from mellyn.transport.env import (
    CODE_INJECTION_ENV_NAMES,
    DEFAULT_DOWNSTREAM_ENV_ALLOWLIST,
    RETIRED_ENV_PREFIXES,
    SECRET_ENV_PREFIXES,
    build_minimal_subprocess_env,
    downstream_environment,
    is_forbidden_env_name,
    parse_allow_env_keys,
)
from mellyn.transport.framing import (
    DEFAULT_CLI_STDIN_READ_CHUNK_BYTES,
    DEFAULT_CLI_STDIN_READAHEAD_BYTES,
    DEFAULT_MAX_LINE_BYTES,
    AsyncByteReader,
    BoundedLineReader,
    BoundedStdinReader,
    ClientWriter,
    RpcId,
    iter_bounded_frames,
)

__all__ = [
    "AsyncByteReader",
    "BoundedLineReader",
    "BoundedStdinReader",
    "CODE_INJECTION_ENV_NAMES",
    "ClientWriter",
    "DEFAULT_CLI_STDIN_READAHEAD_BYTES",
    "DEFAULT_CLI_STDIN_READ_CHUNK_BYTES",
    "DEFAULT_DOWNSTREAM_ENV_ALLOWLIST",
    "DEFAULT_MAX_LINE_BYTES",
    "RETIRED_ENV_PREFIXES",
    "RpcId",
    "SECRET_ENV_PREFIXES",
    "WindowsJob",
    "build_minimal_subprocess_env",
    "downstream_environment",
    "hard_kill_async_subprocess",
    "hard_kill_sync_subprocess",
    "is_forbidden_env_name",
    "iter_bounded_frames",
    "parse_allow_env_keys",
    "run_on_spawner_thread",
    "spawn_contained_async_subprocess",
    "spawn_contained_popen",
    "terminate_sync_subprocess",
]
